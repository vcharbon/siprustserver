//! The scene every anchored-call test plays on: a `B2buaScene` (alice, bob,
//! a real B2BUA routing to bob) whose B2BUA is anchored on a media relay
//! bound on the scene's own recorded fabric, and each party's media address
//! (RFC 5737), apart from the relay's. Its call is the canonical call's
//! media variant.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use b2bua::anchor::{
    notice_channel, AnchorCommand, AnchorGrant, AnchorPort, AnchorRefused, Answer, NoticeAddress,
    NoticeInbox, NoticeSender, Open, Probe, RelayKey, Renew, Unreachable,
};
use b2bua_harness::{callflow, B2buaScene, B2buaSut, B2buaSutBuilder, NoticeSource};
use media_anchor::{NoticeForwarder, RelayAnchor};
use media_harness::player::{Player, PlayerConfig};
use media_harness::{classify, reference_clip, ClassifyOptions, ClipName};
use media_relay::RelayHandle;
use media_relay_core::{Interface, RelayConfig, SessionId, Side};
use scenario_harness::run::RunReport;
use scenario_harness::{Harness, MediaElement};
use sip_net::SignalingNetwork;

pub const RELAY_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
pub const FIRST_PORT: u16 = 30000;
pub const ALICE_MEDIA: &str = "192.0.2.10:49170";
pub const BOB_MEDIA: &str = "198.51.100.20:5004";
/// The relay's inactivity time.
const INACTIVITY: Duration = Duration::from_secs(30);
/// One hop of the harness's fabric.
pub const HOP: Duration = Duration::from_millis(100);
/// The name of the scene's relay pair.
pub const PAIR: &str = "pair-a";
/// The RTP ports of the two sides of the first session the relay grants.
pub const SIDE_A: u16 = FIRST_PORT;
pub const SIDE_B: u16 = FIRST_PORT + 2;

/// Alice's offer: one PCMU stream received at [`ALICE_MEDIA`].
pub const OFFER: &str = "v=0\r\no=alice 2890844526 2890844526 IN IP4 192.0.2.10\r\ns=-\r\n\
                         c=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 49170 RTP/AVP 0\r\n";
/// Bob's answer: the stream received at [`BOB_MEDIA`].
pub const ANSWER: &str = "v=0\r\no=bob 2808844564 2808844564 IN IP4 198.51.100.20\r\ns=-\r\n\
                          c=IN IP4 198.51.100.20\r\nt=0 0\r\nm=audio 5004 RTP/AVP 0\r\n";

/// Where alice's media binds in a call with media: the run's first voice.
pub const ALICE_VOICE: &str = "127.0.0.1:16384";
/// Where bob's media binds in a call with media: the run's second voice.
pub const BOB_VOICE: &str = "127.0.0.1:16386";

/// A call is the canonical call's media variant ([`call`](Self::call)); a
/// test that drives the handshake by hand plays its parties' media through
/// [`player`](Self::player)s, watched by the run's ledger. Its run holds
/// the strict quality of a simulated relay ([`Harness::simulated_relay`]),
/// unless the test states its own.
pub struct Anchored {
    pub scene: B2buaScene,
    pub relay: RelayHandle,
    pub anchor: RelayAnchor,
    /// Forwards the relay's notices to the B2BUA's inbox, routed by the
    /// B2BUA's notice address.
    pub forwarder: NoticeForwarder,
    named: Arc<Named>,
    inbox: Arc<Mutex<Option<NoticeSender>>>,
}

/// The port the scene's B2BUA drives, keeping each opening it asked and
/// each command it sent, in order.
struct Named {
    port: Arc<dyn AnchorPort>,
    opened: Mutex<Vec<Open>>,
    sent: Mutex<Vec<AnchorCommand>>,
}

impl Named {
    /// The name of the session the B2BUA last asked to open.
    fn last(&self) -> String {
        let opened = self.opened.lock().unwrap();
        opened.last().expect("the B2BUA allocated the call's session").session.clone()
    }
}

#[async_trait]
impl AnchorPort for Named {
    fn pair(&self) -> &str {
        self.port.pair()
    }

    async fn open(&self, open: &Open) -> Result<AnchorGrant, AnchorRefused> {
        self.opened.lock().unwrap().push(open.clone());
        self.port.open(open).await
    }

    async fn renew(&self, renew: &Renew) -> Result<Vec<RelayKey>, AnchorRefused> {
        self.port.renew(renew).await
    }

    async fn send(&self, command: &AnchorCommand) -> Result<Answer, Unreachable> {
        self.sent.lock().unwrap().push(command.clone());
        self.port.send(command).await
    }

    async fn list(&self) -> Result<BTreeSet<String>, Unreachable> {
        self.port.list().await
    }

    async fn probe(&self) -> Result<Probe, Unreachable> {
        self.port.probe().await
    }

    fn learns_sources(&self) -> bool {
        self.port.learns_sources()
    }

    fn secures_media(&self) -> bool {
        self.port.secures_media()
    }
}

impl Anchored {
    /// A B2BUA routing every call to bob, anchored on a relay of `pairs`
    /// pairs from [`FIRST_PORT`].
    pub async fn new(name: &str, pairs: u16) -> Self {
        Self::with(name, pairs, |bob_port| B2buaSut::route_all_to("127.0.0.1", bob_port)).await
    }

    /// The B2BUA `build` makes from bob's port, anchored on a relay of
    /// `pairs` pairs from [`FIRST_PORT`].
    pub async fn with(name: &str, pairs: u16, build: impl FnOnce(u16) -> B2buaSutBuilder) -> Self {
        Self::through(name, pairs, |anchor| Arc::new(anchor), build).await
    }

    /// [`with`](Self::with), the B2BUA driving the relay's anchor through
    /// the port `port` makes of it.
    pub async fn through(
        name: &str,
        pairs: u16,
        port: impl FnOnce(RelayAnchor) -> Arc<dyn AnchorPort>,
        build: impl FnOnce(u16) -> B2buaSutBuilder,
    ) -> Self {
        Self::on_network(name, pairs, |recorded| recorded, port, build).await
    }

    /// [`through`](Self::through), the relay binding its ports through the
    /// network `network` makes of the recorded one: a test relay that drops
    /// what it sends.
    pub async fn on_network(
        name: &str,
        pairs: u16,
        network: impl FnOnce(Arc<dyn SignalingNetwork>) -> Arc<dyn SignalingNetwork>,
        port: impl FnOnce(RelayAnchor) -> Arc<dyn AnchorPort>,
        build: impl FnOnce(u16) -> B2buaSutBuilder,
    ) -> Self {
        let bound = NoticeInbox::DEFAULT_BOUND;
        Self::built_on(Harness::new(name), one_address(pairs), bound, network, port, build).await
    }

    /// [`new`](Self::new), the B2BUA's notice inbox holding `bound` notices.
    pub async fn with_notice_bound(name: &str, pairs: u16, bound: NonZeroUsize) -> Self {
        let route = |bob_port| B2buaSut::route_all_to("127.0.0.1", bob_port);
        let anchor = |anchor| Arc::new(anchor) as Arc<dyn AnchorPort>;
        Self::built_on(
            Harness::new(name),
            one_address(pairs),
            bound,
            |recorded| recorded,
            anchor,
            route,
        )
        .await
    }

    /// [`new`](Self::new) on the harness `h`: a fabric of the test's own.
    pub async fn on_harness(h: Harness, pairs: u16) -> Self {
        let route = |bob_port| B2buaSut::route_all_to("127.0.0.1", bob_port);
        let bound = NoticeInbox::DEFAULT_BOUND;
        Self::built_on(
            h,
            one_address(pairs),
            bound,
            |recorded| recorded,
            |anchor| Arc::new(anchor),
            route,
        )
        .await
    }

    /// [`through`](Self::through) on the harness `h`.
    pub async fn through_on(
        h: Harness,
        pairs: u16,
        port: impl FnOnce(RelayAnchor) -> Arc<dyn AnchorPort>,
        build: impl FnOnce(u16) -> B2buaSutBuilder,
    ) -> Self {
        let bound = NoticeInbox::DEFAULT_BOUND;
        Self::built_on(h, one_address(pairs), bound, |recorded| recorded, port, build).await
    }

    /// [`with`](Self::with), the relay being of `interfaces`, each side on the one
    /// its route names.
    pub async fn on_interfaces(
        name: &str,
        interfaces: impl IntoIterator<Item = Interface>,
        build: impl FnOnce(u16) -> B2buaSutBuilder,
    ) -> Self {
        let config = RelayConfig::on(interfaces, INACTIVITY).unwrap();
        let (bound, relay) = (NoticeInbox::DEFAULT_BOUND, (config, true));
        let anchor = |anchor| Arc::new(anchor) as Arc<dyn AnchorPort>;
        Self::built_on(Harness::new(name), relay, bound, |recorded| recorded, anchor, build).await
    }

    /// [`on_network`](Self::on_network) on the harness `h`, over a relay built
    /// with `config`, every interface its first unless `by_name`, the B2BUA's
    /// notice inbox holding `bound` notices.
    async fn built_on(
        h: Harness,
        (config, by_name): (RelayConfig, bool),
        bound: NonZeroUsize,
        network: impl FnOnce(Arc<dyn SignalingNetwork>) -> Arc<dyn SignalingNetwork>,
        port: impl FnOnce(RelayAnchor) -> Arc<dyn AnchorPort>,
        build: impl FnOnce(u16) -> B2buaSutBuilder,
    ) -> Self {
        h.simulated_relay();
        let element = h.media_element("relay");
        let recorded: Arc<dyn SignalingNetwork> = network(element.network());
        let (relay, notices) = media_relay::spawn(recorded, config);
        let forwarder = NoticeForwarder::spawn(notices);
        let inbox = Arc::new(Mutex::new(None));
        let source = inbox_source(&forwarder, &inbox, bound);
        let anchor = RelayAnchor::new(relay.clone(), PAIR);
        let anchor = if by_name { anchor } else { anchor.serving_every_interface() };
        let named = Arc::new(Named {
            port: port(anchor.clone()),
            opened: Mutex::default(),
            sent: Mutex::default(),
        });
        let port: Arc<dyn AnchorPort> = Arc::new(Pairing { inner: named.clone(), element });
        let anchored = |bob_port| build(bob_port).anchor(port).relay_notices(source);
        let scene = B2buaScene::on_harness(h, anchored).await;
        Self { scene, relay, anchor, forwarder, named, inbox }
    }

    /// The canonical call through the anchored B2BUA, with media: each party
    /// says its own clip from the answer to the BYE, and the run's end
    /// judges what each heard and the media rules, the relay an element
    /// with its pairs.
    pub fn call(&self) -> callflow::Call<'_> {
        self.scene.call().with_media()
    }

    /// A player named `name` bound at `addr`, watched by the run's ledger.
    pub async fn player(&self, name: &str, addr: &str) -> Player {
        self.scene.h.media_player(name, addr).await
    }

    /// A player named `name` configured by `config`, bound at `addr` for
    /// RTP and at the port above for RTCP (RFC 3550 §11), watched by the
    /// run's ledger.
    pub async fn player_with_rtcp(&self, name: &str, addr: &str, config: PlayerConfig) -> Player {
        self.scene.h.media_player_with_rtcp(name, addr, config).await
    }

    /// `alice` plays her clip to the relay's side A and `bob` his to side B
    /// of the call's session at once; the clip each of them is judged to
    /// have heard meanwhile, alice's first.
    pub async fn exchange(
        &self,
        alice: &Player,
        bob: &Player,
    ) -> (Option<ClipName>, Option<ClipName>) {
        let (alice_before, bob_before) = (alice.heard().pcm.len(), bob.heard().pcm.len());
        let alice_plays = alice.say(reference_clip(ClipName::Alice), self.at(SIDE_A));
        let bob_plays = bob.say(reference_clip(ClipName::Bob), self.at(SIDE_B));
        self.scene.h.advance(Duration::from_secs(2)).await;
        alice_plays.await.unwrap();
        bob_plays.await.unwrap();
        self.scene.h.advance(HOP * 2).await;
        let opts = ClassifyOptions::default();
        let judged = |heard: &[i16]| classify(heard, &opts).matched;
        let alice_heard = alice.heard().pcm;
        let bob_heard = bob.heard().pcm;
        let alice_heard = alice_heard.get(alice_before..).unwrap_or_default();
        let bob_heard = bob_heard.get(bob_before..).unwrap_or_default();
        (judged(alice_heard), judged(bob_heard))
    }

    /// The far address the relay holds for `side` of the call's session.
    pub async fn stated(&self, side: Side) -> Option<SocketAddr> {
        let report = self.relay.query(self.session()).await.unwrap()?;
        report.side(side).and_then(|s| s.stated).map(|far| far.rtp)
    }

    /// The sender of the B2BUA's notice inbox: what a host delivers by hand.
    pub fn notices(&self) -> NoticeSender {
        let inbox = self.inbox.lock().unwrap();
        inbox.clone().expect("the B2BUA was given its notice inbox")
    }

    /// The name of the session the B2BUA last allocated, the call's.
    pub fn session_name(&self) -> String {
        self.named.last()
    }

    /// The sessions the B2BUA allocated on the relay so far.
    pub fn sessions_allocated(&self) -> usize {
        self.named.opened.lock().unwrap().len()
    }

    /// Every opening the B2BUA asked of the relay so far, in order, as it
    /// asked it.
    pub fn openings(&self) -> Vec<Open> {
        self.named.opened.lock().unwrap().clone()
    }

    /// Every command the B2BUA sent the relay so far, in order, as it sent
    /// it.
    pub fn commands(&self) -> Vec<AnchorCommand> {
        self.named.sent.lock().unwrap().clone()
    }

    /// The relay's id of the session the B2BUA last allocated, the call's.
    pub fn session(&self) -> SessionId {
        RelayAnchor::relay_session(&self.named.last())
    }

    /// The relay's address of local port `port`.
    pub fn at(&self, port: u16) -> SocketAddr {
        SocketAddr::new(RELAY_IP, port)
    }

    /// The sessions the relay holds now.
    pub async fn sessions(&self) -> usize {
        self.relay.status().await.unwrap().counters.sessions
    }

    /// Assert that the anchor met no refusal and stated no far address of a
    /// session the relay does not hold, close the relay, then finish the
    /// scene: every call reaped, the RFC audit and the media rules gated, no
    /// player's refused send undeclared, and the layer audit's verdict
    /// asserted.
    pub async fn finish(self) -> RunReport {
        self.finish_with_not_held(0).await
    }

    /// [`finish`](Self::finish), the anchor having stated `not_held` far
    /// addresses of a session the relay does not hold: one that went while
    /// its call lived.
    pub async fn finish_with_not_held(self, not_held: u64) -> RunReport {
        self.finish_counting(0, not_held).await
    }

    /// [`finish`](Self::finish), the relay having refused `refused` of the
    /// anchor's commands.
    pub async fn finish_refusing(self, refused: u64) -> RunReport {
        self.finish_counting(refused, 0).await
    }

    /// [`finish`](Self::finish), every failing finding of the layer audit
    /// one of `findings` names: a rule and the peer that breaks it on
    /// purpose, waived on the RFC audit by name, which still gates the B2BUA.
    /// A finding is the peer's where its bind is the peer's, or where its
    /// detail names the peer as the sender.
    pub async fn finish_with_peer_finding(self, findings: &[(&str, SocketAddr)]) -> RunReport {
        let findings: Vec<(&str, String)> =
            findings.iter().map(|(rule, peer)| (*rule, peer.to_string())).collect();
        let theirs = |a: &Anomaly| {
            findings.iter().any(|(rule, peer)| {
                a.check == *rule
                    && (a.bind_key.as_deref() == Some(peer.as_str())
                        || a.detail.starts_with(&format!("{peer}: ")))
            })
        };
        self.finish_judged(0, 0, &theirs).await
    }

    async fn finish_counting(self, refused: u64, not_held: u64) -> RunReport {
        self.finish_judged(refused, not_held, &|_| false).await
    }

    /// Finish the scene, `refused` and `not_held` the relay's counts; every
    /// failing finding the layer recorded, not only the first, `accepted`.
    async fn finish_judged(
        self,
        refused: u64,
        not_held: u64,
        accepted: &dyn Fn(&Anomaly) -> bool,
    ) -> RunReport {
        assert_eq!(self.anchor.refused(), refused, "commands the relay refused");
        assert_eq!(self.anchor.not_held(), not_held, "far addresses of a session not held");
        self.relay.close().await.unwrap();
        let recorder = self.scene.h.recorder();
        let report = self.scene.finish().await;
        let audit_kinds = ["signalingAudit", "queueLeak", "undeliverable", "inFlightImbalance"];
        let unaccepted: Vec<_> = recorder
            .anomalies()
            .into_iter()
            .filter(|a| audit_kinds.contains(&a.kind) && a.severity.fails())
            .map(|a| Anomaly { check: a.check, detail: a.detail, bind_key: a.bind_key })
            .filter(|a| !accepted(a))
            .collect();
        assert!(unaccepted.is_empty(), "layer audit: {unaccepted:?}, first {:?}", report.audit);
        report
    }
}

/// A relay of `pairs` pairs from [`FIRST_PORT`] on [`RELAY_IP`], whatever the
/// interface a side names.
fn one_address(pairs: u16) -> (RelayConfig, bool) {
    (RelayConfig::new(RELAY_IP, FIRST_PORT, pairs, INACTIVITY).unwrap(), false)
}

/// A failing finding of the layer audit: its rule, what it says, and the
/// bind it was recorded on.
#[derive(Debug)]
pub struct Anomaly {
    pub check: String,
    pub detail: String,
    pub bind_key: Option<String>,
}

/// The source of the B2BUA's notice inbox: `bound` notices, routed at
/// `forwarder` under the B2BUA's notice address, its sender kept in `kept`.
fn inbox_source(
    forwarder: &NoticeForwarder,
    kept: &Arc<Mutex<Option<NoticeSender>>>,
    bound: NonZeroUsize,
) -> NoticeSource {
    let (forwarder, kept) = (forwarder.clone(), kept.clone());
    Arc::new(move |address: &NoticeAddress| {
        let (sender, inbox) = notice_channel(bound);
        forwarder.route(address.as_str(), sender.clone());
        *kept.lock().unwrap() = Some(sender);
        inbox
    })
}

/// The anchor port the B2BUA drives, stating each session it grants as the
/// relay's two pairs of ports: the caller's side with the callee's, RTP and
/// RTCP on the port above (RFC 3550 §11).
struct Pairing {
    inner: Arc<dyn AnchorPort>,
    element: MediaElement,
}

#[async_trait]
impl AnchorPort for Pairing {
    fn pair(&self) -> &str {
        self.inner.pair()
    }

    async fn open(&self, open: &Open) -> Result<AnchorGrant, AnchorRefused> {
        let grant = self.inner.open(open).await?;
        let rtcp = |rtp: SocketAddr| SocketAddr::new(rtp.ip(), rtp.port() + 1);
        self.element.pair(grant.caller, grant.callee);
        self.element.pair(rtcp(grant.caller), rtcp(grant.callee));
        Ok(grant)
    }

    async fn renew(&self, renew: &Renew) -> Result<Vec<RelayKey>, AnchorRefused> {
        self.inner.renew(renew).await
    }

    async fn send(&self, command: &AnchorCommand) -> Result<Answer, Unreachable> {
        self.inner.send(command).await
    }

    async fn list(&self) -> Result<BTreeSet<String>, Unreachable> {
        self.inner.list().await
    }

    async fn probe(&self) -> Result<Probe, Unreachable> {
        self.inner.probe().await
    }

    fn learns_sources(&self) -> bool {
        self.inner.learns_sources()
    }

    fn secures_media(&self) -> bool {
        self.inner.secures_media()
    }
}
