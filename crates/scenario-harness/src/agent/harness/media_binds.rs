//! The media endpoints of a run: binds on the recording's media view, so
//! what two of them exchange is the run's media plane (ADR-0081 §1), how
//! the run's artifacts read its RTP streams, and how its media rules check
//! them at `finish`.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;

use layer_harness::{NetworkTag, Stamped};
use media_harness::player::{Player, PlayerConfig, SecuredMedia};
use rtp_rules::{Formats, Signalling, Tolerance};
use rtp_trace::{MediaTrace, StreamOptions};
use sip_net::{BindError, BindUdpOpts, SignalingNetwork, UdpEndpoint};
use sip_net_testkit::{Beneath, ParanoidSignalingNetwork, SignalingNetworkEvent};

use super::super::media_gate::{media_gate, MediaGate};
use super::super::media_signalling::negotiated;
use super::super::voice::{AgentVoice, ListenerQuality};
use super::super::waiver::WaiverState;
use super::element_binds::MediaElement;
use super::{Harness, SUT_QUEUE_MAX};

impl Harness {
    /// An element named `name` (a relay) that does not touch RTP: its
    /// [`network`](MediaElement::network) binds its ports on the recording's
    /// media view under the paranoid decorator, so a datagram between two
    /// media binds is a media record (a bind made anywhere else is a SIP
    /// bind), and its [`pair`](MediaElement::pair)s state which ports
    /// forward to each other. At `finish`, every packet out of one port must
    /// equal a packet that reached its pair (ADR-0082 §7).
    pub fn media_element(&self, name: impl Into<String>) -> MediaElement {
        let ports = self.media.elements.clone();
        MediaElement::new(name.into(), ports, self.media_view_network(), self.recorder.clone())
    }

    /// The run's media endpoints reach their far parties outside the
    /// recording (a relay in another process, over real sockets): from now
    /// each agent's media, each player and each media bind is made on the
    /// recording's outside media view, so every datagram it sends or takes
    /// is a media record, its sends in flight for good, and an agent's
    /// media binds on any clock. Called before the run's first media bind;
    /// refused once an agent's media, a player, a media bind
    /// ([`bind_media_peer`](Self::bind_media_peer)) or an element
    /// ([`media_element`](Self::media_element)) is made.
    #[track_caller]
    pub fn media_outside(&self) {
        self.voices().go_outside();
    }

    /// The party whose media binds at RTP address `at` secures it with
    /// `media`, on `at` and on the port above for RTCP: each media bind made
    /// there from now, a player's, an agent's or a raw one, sends and hears
    /// SRTP on the wire, while the run's trace, its media rules and what the
    /// party hears are the plain packets above it. The far party's SRTP is
    /// on the trace too when a bind of the run takes it: a relay that ends
    /// SRTP stands outside the recording
    /// ([`media_outside`](Self::media_outside)). Refused once a bind was
    /// made there.
    #[track_caller]
    pub fn secure_media(&self, at: SocketAddr, media: &SecuredMedia) {
        self.voices().secured().secure(at, media);
    }

    /// The recording's media view under the paranoid decorator, its outside
    /// view on a run whose media goes outside the recording; the run's view
    /// for good from now.
    fn media_view_network(&self) -> Arc<dyn SignalingNetwork> {
        let outside = self.voices().take_view();
        let view = self.voices().secured().view(&self.recording, outside);
        Arc::new(ParanoidSignalingNetwork::new(Arc::new(view)))
    }

    /// Bind a raw media endpoint for a SIMULATED party (an RTP player) at
    /// `addr` on the recording's media view, as no element: a UA-role
    /// (`{Uac, Uas}`) bind on an `Ext` lane named `name`, as
    /// [`bind_peer`](Self::bind_peer) binds. Returns the endpoint and the
    /// address the bind was given (port 0 resolved to the OS's port), its
    /// lane's address.
    pub async fn bind_media_peer(
        &self,
        name: impl Into<String>,
        addr: &str,
    ) -> (Box<dyn UdpEndpoint>, SocketAddr) {
        let addr: SocketAddr = addr.parse().unwrap_or_else(|e| panic!("bad addr {addr:?}: {e}"));
        let roles = HashSet::from([sip_net::UaRole::Uac, sip_net::UaRole::Uas]);
        let opts = BindUdpOpts::new(addr, SUT_QUEUE_MAX).with_roles(roles);
        let network = self.media_view_network();
        let ep = network.bind_udp(opts).await.unwrap_or_else(|e| panic!("bind {addr} failed: {e}"));
        let addr = ep.local_addr();
        self.register_lane(addr, name.into(), NetworkTag::Ext);
        (ep, addr)
    }

    /// A simulated party's RTP player named `name`, bound at `addr` by
    /// [`bind_media_peer`](Self::bind_media_peer), its refused sends watched
    /// by the run's ledger: a send it could not make fails the run at
    /// [`finish`](Self::finish) or drop, unless declared
    /// ([`declare_refused`](Self::declare_refused)). A name already a lane or
    /// a player of the run, an agent's `<agent>-media` included, is refused.
    pub async fn media_player(&self, name: &str, addr: &str) -> Player {
        self.voices().built().refuse_taken(name);
        let (endpoint, at) = self.bind_media_peer(name, addr).await;
        let player = Player::new(endpoint, PlayerConfig::for_address(at))
            .unwrap_or_else(|e| panic!("{name}'s player: {e}"));
        self.voices().watch(name, &player);
        player
    }

    /// [`media_player`](Self::media_player) playing by `config`, bound for
    /// RTP at `addr` and for RTCP at the port above (RFC 3550 §11), the RTCP
    /// bind on a lane `<name>-rtcp`.
    pub async fn media_player_with_rtcp(
        &self,
        name: &str,
        addr: &str,
        config: PlayerConfig,
    ) -> Player {
        self.voices().built().refuse_taken(name);
        let (rtp, at) = self.bind_media_peer(name, addr).await;
        let rtcp_at = SocketAddr::new(at.ip(), at.port().saturating_add(1)).to_string();
        let (rtcp, _) = self.bind_media_peer(format!("{name}-rtcp"), &rtcp_at).await;
        let player =
            Player::with_rtcp(rtp, rtcp, config).unwrap_or_else(|e| panic!("{name}'s player: {e}"));
        self.voices().watch(name, &player);
        player
    }

    /// A bare media endpoint at `addr` on the run's media view, as no lane
    /// and no player: what a driver that plays its own media binds, as
    /// [`AgentBinder::media_bind`](crate::AgentBinder::media_bind) binds
    /// one: every datagram it sends or takes is on the trace, whatever its
    /// far party is, so that media sent where nothing listens is seen; the
    /// network's refusal where the bind is refused.
    pub async fn media_bind(&self, addr: SocketAddr) -> Result<Box<dyn UdpEndpoint>, BindError> {
        let opts = BindUdpOpts::new(addr, SUT_QUEUE_MAX);
        self.voices().take_view();
        let view = self.voices().secured().view(&self.recording, true);
        ParanoidSignalingNetwork::new(Arc::new(view)).bind_udp(opts).await
    }

    /// [`media_bind`](Self::media_bind), `beneath` standing between the
    /// record of the endpoint and its socket.
    pub async fn media_bind_over(
        &self,
        addr: SocketAddr,
        beneath: Beneath,
    ) -> Result<Box<dyn UdpEndpoint>, BindError> {
        let opts = BindUdpOpts::new(addr, SUT_QUEUE_MAX);
        self.voices().take_view();
        let view = self.recording.media_view_outside().over(beneath);
        ParanoidSignalingNetwork::new(Arc::new(view)).bind_udp(opts).await
    }

    /// The media trace of the run so far: every datagram of its media binds.
    pub fn media_trace(&self) -> MediaTrace {
        sip_net_testkit::media_trace(&self.recorder)
    }

    /// What the run's recorded SIP negotiated for its media, one session per
    /// Call-ID, and the formats its `rtpmap`s bind; `None` where no message
    /// carried a session description.
    pub fn negotiated_media(&self) -> Option<(Signalling, Formats)> {
        negotiated(&self.wire_entries())
    }

    /// The media hold of an agent bound on this harness: unbound until the
    /// agent asks ([`Agent::media`](crate::Agent::media)).
    pub(crate) fn agent_voice(&self) -> AgentVoice {
        AgentVoice::on(self.run_shared())
    }

    /// Fail the run when a player met a refused send it did not declare or
    /// a listener judgement fails it; else print each listener's figure, a
    /// degradation marked.
    pub(in crate::agent) fn judge_voices(&self, waivers: &[WaiverState]) {
        if std::thread::panicking() {
            return;
        }
        self.voices().check_sends();
        if let Some(failure) = self.voices().misheard_failure(&self.name, waivers) {
            panic!("{failure}");
        }
        for line in self.voices().passing_lines(&self.name, waivers) {
            eprintln!("{line}");
        }
    }

    /// Declare that the player named `name`
    /// ([`media_player`](Self::media_player)) refuses `count` sends by the
    /// run's end, as a scene that injects a send fault does.
    pub fn declare_refused(&self, name: &str, count: u64) {
        self.voices().built().declare_refused_as(name, count);
    }

    /// Judge what each listener heard with `quality` instead of
    /// [`ListenerQuality::DEFAULT`]: the one place a test tightens or widens
    /// what the listener judgement accepts.
    pub fn listener_quality(&self, quality: ListenerQuality) {
        self.voices().set_quality(quality);
    }

    /// Judge what `listener` heard with `quality`, whatever the run's
    /// listener judgement accepts of the others: an allowance justified for
    /// one listener held to that listener.
    pub fn listener_quality_of(&self, listener: &super::super::Agent, quality: ListenerQuality) {
        self.voices().set_quality_of(&listener.name, quality);
    }

    /// Measure what the media rules count rather than gate with `quality`
    /// instead of [`ListenerQuality::DEFAULT`]: the one place a test
    /// tightens or widens what the media measure accepts.
    pub fn measure_quality(&self, quality: ListenerQuality) {
        self.voices().set_measure_quality(quality);
    }

    /// The strict quality of a suite whose relay is simulated on a lossless
    /// fabric: the media measure accepts nothing
    /// ([`ListenerQuality::NOTHING_LOST`]), the rules knowing what the
    /// relay owes; the listener judgement accepts
    /// [`ListenerQuality::SIMULATED_RELAY`].
    pub fn simulated_relay(&self) {
        self.listener_quality(ListenerQuality::SIMULATED_RELAY);
        self.measure_quality(ListenerQuality::NOTHING_LOST);
    }

    /// Read the run's RTP streams with `options` in its artifacts and its
    /// failure dump, and check them with its telephone-event payload type:
    /// the one its session negotiated, a gap other than the default.
    pub fn read_streams_with(&self, options: StreamOptions) {
        self.stream_options.set(options);
    }

    /// Check the run's media plane at `finish` within `tolerance`:
    /// [`Tolerance::CAPTURE`] for a run on the real clock. The paused
    /// clock's default is [`Tolerance::EXACT`].
    pub fn media_tolerance(&self, tolerance: Tolerance) {
        self.media.tolerance.set(tolerance);
    }

    /// The media rules over the run so far, its SIP `events` read for its
    /// signalling, measured with the run's quality, `waivers` applied;
    /// `None` for a run with no media plane.
    pub(in crate::agent) fn media_gate(
        &self,
        events: &[Stamped<SignalingNetworkEvent>],
        waivers: &[WaiverState],
    ) -> Option<MediaGate> {
        let checked = (self.media.checked(), self.voices().measure_quality());
        media_gate(&self.recorder, events, checked, waivers)
    }

    /// The failure the media rules find over the run so far, its waivers
    /// applied, else the media measure's, else the listener judgement's:
    /// what a wrapper that disarmed the Drop gate
    /// ([`disarm_cseq_gate`](Self::disarm_cseq_gate)) raises at its own
    /// close. `None` when nothing fails or the run has no media plane. The
    /// run's refused sends are checked when its voices drop.
    pub fn media_gate_failure(&self) -> Option<String> {
        let events = self.recording.channel().snapshot();
        let gate = self.media_gate(&events, &self.waivers.borrow());
        let rules = gate.and_then(|gate| gate.failure(&self.name));
        rules.or_else(|| self.voices().misheard_failure(&self.name, &self.waivers.borrow()))
    }
}
