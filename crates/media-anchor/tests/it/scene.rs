//! The scene every anchored-call test plays on: a `B2buaScene` (alice, bob,
//! a real B2BUA routing to bob) whose B2BUA is anchored on a media relay
//! bound on the scene's own recorded fabric, and each party's media address
//! (RFC 5737), apart from the relay's.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use b2bua::anchor::AnchorPort;
use b2bua_harness::{B2buaScene, B2buaSut, B2buaSutBuilder};
use media_anchor::RelayAnchor;
use media_harness::player::{Player, PlayerConfig};
use media_harness::{classify, reference_clip, ClassifyOptions, ClipName, SendLedger};
use media_relay::RelayHandle;
use media_relay_core::{Notice, RelayConfig, SessionId, Side};
use scenario_harness::run::RunReport;
use scenario_harness::Harness;
use sip_net::SignalingNetwork;
use sip_net_testkit::ParanoidSignalingNetwork;
use tokio::sync::mpsc::UnboundedReceiver;

pub const RELAY_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
pub const FIRST_PORT: u16 = 30000;
pub const ALICE_MEDIA: &str = "192.0.2.10:49170";
pub const BOB_MEDIA: &str = "198.51.100.20:5004";
/// One hop of the harness's fabric.
pub const HOP: Duration = Duration::from_millis(100);
/// The instance token of the scene's anchor.
pub const ANCHOR_INSTANCE: &str = "anchor-a";
/// The name of the first session the scene's anchor grants, and its two
/// sides' RTP ports.
pub const SESSION: &str = "anchor-a#1";
pub const SIDE_A: u16 = FIRST_PORT;
pub const SIDE_B: u16 = FIRST_PORT + 2;

/// Alice's offer: one PCMU stream received at [`ALICE_MEDIA`].
pub const OFFER: &str = "v=0\r\no=alice 2890844526 2890844526 IN IP4 192.0.2.10\r\ns=-\r\n\
                         c=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 49170 RTP/AVP 0\r\n";
/// Bob's answer: the stream received at [`BOB_MEDIA`].
pub const ANSWER: &str = "v=0\r\no=bob 2808844564 2808844564 IN IP4 198.51.100.20\r\ns=-\r\n\
                          c=IN IP4 198.51.100.20\r\nt=0 0\r\nm=audio 5004 RTP/AVP 0\r\n";

/// `sends` watches every player the scene binds: a send one of them could
/// not make fails the test at the scene's finish or drop, unless the test
/// declares it.
pub struct Anchored {
    pub scene: B2buaScene,
    pub relay: RelayHandle,
    pub anchor: RelayAnchor,
    pub sends: SendLedger,
    _notices: UnboundedReceiver<Notice>,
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
        let h = Harness::new(name);
        let recorded: Arc<dyn SignalingNetwork> =
            Arc::new(ParanoidSignalingNetwork::new(Arc::new(h.recording())));
        let config =
            RelayConfig::new(RELAY_IP, FIRST_PORT, pairs, Duration::from_secs(30)).unwrap();
        let (relay, notices) = media_relay::spawn(recorded, config);
        let anchor = RelayAnchor::spawn(relay.clone(), RELAY_IP, ANCHOR_INSTANCE);
        let port = port(anchor.clone());
        let scene = B2buaScene::on_harness(h, |bob_port| build(bob_port).anchor(port)).await;
        Self { scene, relay, anchor, sends: SendLedger::default(), _notices: notices }
    }

    /// A player named `name` bound at `addr`, watched by [`sends`](Self::sends).
    pub async fn player(&self, name: &str, addr: &str) -> Player {
        let (endpoint, _) = self.scene.h.bind_peer(name, addr).await;
        let player =
            Player::new(endpoint, PlayerConfig::for_address(addr.parse().unwrap())).unwrap();
        self.sends.watch(name, &player);
        player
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

    /// The relay's id of [`SESSION`], the call's session.
    pub fn session(&self) -> SessionId {
        self.anchor.relay_session(SESSION).expect("the anchor granted the call's session")
    }

    /// The relay's address of local port `port`.
    pub fn at(&self, port: u16) -> SocketAddr {
        SocketAddr::new(RELAY_IP, port)
    }

    /// The sessions the relay holds now.
    pub async fn sessions(&self) -> usize {
        self.relay.status().await.unwrap().counters.sessions
    }

    /// Assert that the anchor met no refusal and no player a refused send
    /// but those declared, close the relay, then finish the scene: every
    /// call reaped, the RFC audit gated, and the layer audit's verdict
    /// asserted.
    pub async fn finish(self) -> RunReport {
        assert_eq!(self.anchor.refused(), 0, "the relay took every command");
        self.sends.check();
        self.relay.close().await.unwrap();
        let report = self.scene.finish().await;
        assert!(report.audit.is_ok(), "layer audit: {:?}", report.audit);
        report
    }
}
