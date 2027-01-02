//! A media relay every worker of a cluster shares that forwards audio: one
//! relay bound on the run's media view and driven through one anchor, so the
//! session one worker allocated is the one another states far addresses on
//! and releases; each session it grants paired port to port for the media
//! rules, and each party's player at its own address (RFC 5737), apart from
//! the relay's.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use b2bua::anchor::{
    notice_channel, AnchorCommand, AnchorGrant, AnchorPort, AnchorRefused, Answer, NoticeAddress,
    NoticeInbox, NoticeSender, Open, Probe, Unreachable,
};
use b2bua_harness::NoticeSource;
use failover_harness::FailoverHarness;
use media_anchor::{NoticeForwarder, RelayAnchor};
use media_harness::player::{Player, PlayerConfig};
use media_harness::{classify, reference_clip, ClassifyOptions, ClipName, SendLedger};
use media_relay::RelayHandle;
use media_relay_core::{RelayConfig, SessionId, Side};
use scenario_harness::faulty_relay::{faulty, Fault};
use scenario_harness::MediaElement;

pub(crate) const RELAY_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
const FIRST_PORT: u16 = 30000;
/// The RTP ports of the two sides of the first session the relay grants.
pub(crate) const SIDE_A: u16 = FIRST_PORT;
pub(crate) const SIDE_B: u16 = FIRST_PORT + 2;
const PAIR: &str = "pair-a";
pub(crate) const ALICE_MEDIA: &str = "192.0.2.10:49170";
pub(crate) const BOB_MEDIA: &str = "198.51.100.20:5004";

/// Alice's offer: one PCMU stream received at [`ALICE_MEDIA`].
pub(crate) const OFFER: &str = "v=0\r\no=alice 2890844526 2890844526 IN IP4 192.0.2.10\r\n\
                                s=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 49170 RTP/AVP 0\r\n";
/// Bob's answer: the stream received at [`BOB_MEDIA`].
pub(crate) const ANSWER: &str = "v=0\r\no=bob 2808844564 2808844564 IN IP4 198.51.100.20\r\n\
                                 s=-\r\nc=IN IP4 198.51.100.20\r\nt=0 0\r\nm=audio 5004 RTP/AVP 0\r\n";
/// Alice's offer as bob receives it: received at side B.
pub(crate) const OFFERED_TO_BOB: &str =
    "v=0\r\no=alice 2890844526 2890844526 IN IP4 192.0.2.10\r\n\
                                         s=-\r\nc=IN IP4 203.0.113.1\r\nt=0 0\r\n\
                                         m=audio 30002 RTP/AVP 0\r\n";
/// Bob's answer as alice receives it: received at side A.
pub(crate) const ANSWERED_TO_ALICE: &str = "v=0\r\no=bob 2808844564 2808844564 IN IP4 \
                                            198.51.100.20\r\ns=-\r\nc=IN IP4 203.0.113.1\r\n\
                                            t=0 0\r\nm=audio 30000 RTP/AVP 0\r\n";

/// The relay the cluster's workers share. `sends` watches every player bound
/// through [`player`](Self::player): a send one of them could not make fails
/// the test at [`close`](Self::close).
pub(crate) struct ForwardingRelay {
    relay: RelayHandle,
    anchor: RelayAnchor,
    sends: SendLedger,
    named: Arc<Named>,
    forwarder: NoticeForwarder,
    inboxes: Arc<Mutex<BTreeMap<String, NoticeSender>>>,
}

/// A harness named `name` over workers `b1` and `b2`, every worker it spawns
/// given one forwarding relay of eight pairs, whose notices reach the worker
/// each names by its notice address, and that relay. The notices' source is
/// given the harness before the relay: the harness keeps it either way. Its
/// run holds the strict quality of a simulated relay
/// ([`FailoverHarness::simulated_relay`]).
pub(crate) fn forwarding(name: &str) -> (FailoverHarness, ForwardingRelay) {
    forwarding_through(name, Arc::new(Forwards))
}

/// [`forwarding`], the relay binding its ports through `fault`.
pub(crate) fn forwarding_through(
    name: &str,
    fault: Arc<dyn Fault>,
) -> (FailoverHarness, ForwardingRelay) {
    let fh = FailoverHarness::new(name, &["b1", "b2"]);
    fh.simulated_relay();
    let element = fh.media_element("relay");
    let config = RelayConfig::new(RELAY_IP, FIRST_PORT, 8, Duration::from_secs(30)).unwrap();
    let (relay, notices) = media_relay::spawn(faulty(element.network(), fault), config);
    let forwarder = NoticeForwarder::spawn(notices);
    let inboxes = Arc::new(Mutex::new(BTreeMap::new()));
    let (routed, kept) = (forwarder.clone(), inboxes.clone());
    let source: NoticeSource = Arc::new(move |address: &NoticeAddress| {
        let (sender, inbox) = notice_channel(NoticeInbox::DEFAULT_BOUND);
        routed.route(address.as_str(), sender.clone());
        kept.lock().unwrap().insert(address.as_str().to_owned(), sender);
        inbox
    });
    let anchor = RelayAnchor::new(relay.clone(), PAIR);
    let named = Arc::new(Named { port: Arc::new(anchor.clone()), names: Mutex::default() });
    let port: Arc<dyn AnchorPort> = Arc::new(Pairing { inner: named.clone(), element });
    let sends = SendLedger::default();
    let relay = ForwardingRelay { relay, anchor, sends, named, forwarder, inboxes };
    (fh.with_worker_notices(source).with_worker_anchor(port), relay)
}

impl ForwardingRelay {
    /// A player named `name` bound at `addr` on `fh`'s media view, watched
    /// by the relay's send ledger.
    pub(crate) async fn player(&self, fh: &FailoverHarness, name: &str, addr: &str) -> Player {
        let (endpoint, _) = fh.bind_media_peer(name, addr).await;
        let player =
            Player::new(endpoint, PlayerConfig::for_address(addr.parse().unwrap())).unwrap();
        self.sends.watch(name, &player);
        player
    }

    /// `alice` plays her clip to side A and `bob` his to side B of the
    /// call's session at once; the clip each of them is judged to have
    /// heard, alice's first.
    pub(crate) async fn exchange(
        &self,
        fh: &FailoverHarness,
        alice: &Player,
        bob: &Player,
    ) -> (Option<ClipName>, Option<ClipName>) {
        let alice_plays = alice.say(reference_clip(ClipName::Alice), at(SIDE_A));
        let bob_plays = bob.say(reference_clip(ClipName::Bob), at(SIDE_B));
        fh.advance(Duration::from_secs(2)).await;
        alice_plays.await.unwrap();
        bob_plays.await.unwrap();
        fh.advance(Duration::from_millis(200)).await;
        let opts = ClassifyOptions::default();
        let judged = |heard: &[i16]| classify(heard, &opts).matched;
        (judged(&alice.heard().pcm), judged(&bob.heard().pcm))
    }

    /// The far address the relay holds for `side` of the call's session.
    pub(crate) async fn stated(&self, side: Side) -> Option<SocketAddr> {
        let report = self.relay.query(self.session()).await.unwrap()?;
        report.side(side).and_then(|s| s.stated).map(|far| far.rtp)
    }

    /// Every allocation the workers asked the relay for, by session name.
    pub(crate) fn allocated(&self) -> Vec<String> {
        self.named.names.lock().unwrap().clone()
    }

    /// Opens `session` on the relay for no worker: a session no call owns.
    pub(crate) async fn hold_unowned(&self, session: &str) {
        self.anchor.open(&Open::new(session, PAIR)).await.expect("the relay has room");
    }

    /// The sessions the relay holds now.
    pub(crate) async fn sessions(&self) -> usize {
        self.relay.status().await.unwrap().counters.sessions
    }

    /// The sender of the notice inbox of the worker whose notice address is
    /// `worker`'s SIP address: what a host delivers to it by hand.
    pub(crate) fn notices_to(&self, worker: SocketAddr) -> NoticeSender {
        let inboxes = self.inboxes.lock().unwrap();
        inboxes.get(&worker.to_string()).cloned().expect("the worker was given its inbox")
    }

    /// Let the call's session go as the relay lets one go on its own: its
    /// notice goes to the worker that last stated a far address of it.
    pub(crate) async fn expire(&self) {
        assert!(self.relay.expire(self.session()).await.unwrap(), "the relay held the session");
    }

    /// Assert that the relay took every command, no far address was stated
    /// of a session it does not hold, every notice of a session gone reached
    /// a worker and no player met a refused send, then close the relay.
    pub(crate) async fn close(self) {
        assert_eq!(self.anchor.refused(), 0, "the relay took every command");
        assert_eq!(self.anchor.not_held(), 0, "far addresses of a session not held");
        assert_eq!(self.forwarder.unrouted(), 0, "notices that reached no worker");
        self.sends.check();
        self.relay.close().await.unwrap();
    }

    fn session(&self) -> SessionId {
        let names = self.named.names.lock().unwrap();
        RelayAnchor::relay_session(names.last().expect("a worker allocated the call's session"))
    }
}

/// The fault that leaves every datagram of the relay's ports as it is.
struct Forwards;

impl Fault for Forwards {}

/// The relay's address of local port `port`.
pub(crate) fn at(port: u16) -> SocketAddr {
    SocketAddr::new(RELAY_IP, port)
}

/// The anchor the workers drive, keeping the name of each session asked.
struct Named {
    port: Arc<dyn AnchorPort>,
    names: Mutex<Vec<String>>,
}

#[async_trait]
impl AnchorPort for Named {
    fn pair(&self) -> &str {
        self.port.pair()
    }

    async fn open(&self, open: &Open) -> Result<AnchorGrant, AnchorRefused> {
        self.names.lock().unwrap().push(open.session.clone());
        self.port.open(open).await
    }

    async fn send(&self, command: &AnchorCommand) -> Result<Answer, Unreachable> {
        self.port.send(command).await
    }

    async fn list(&self) -> Result<BTreeSet<String>, Unreachable> {
        self.port.list().await
    }

    async fn probe(&self) -> Result<Probe, Unreachable> {
        self.port.probe().await
    }
}

/// The anchor port stating each session it grants as the relay's two pairs
/// of ports: the caller's side with the callee's, RTP and RTCP on the port
/// above (RFC 3550 §11).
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

    async fn send(&self, command: &AnchorCommand) -> Result<Answer, Unreachable> {
        self.inner.send(command).await
    }

    async fn list(&self) -> Result<BTreeSet<String>, Unreachable> {
        self.inner.list().await
    }

    async fn probe(&self) -> Result<Probe, Unreachable> {
        self.inner.probe().await
    }
}
