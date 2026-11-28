//! The scene every anchored-call test plays on: a `B2buaScene` (alice, bob,
//! a real B2BUA routing to bob) whose B2BUA is anchored on a media relay
//! bound on the scene's own recorded fabric, and each party's media address
//! (RFC 5737), apart from the relay's.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use b2bua::anchor::AnchorPort;
use b2bua_harness::{B2buaScene, B2buaSut, B2buaSutBuilder, LimiterLeak};
use media_anchor::RelayAnchor;
use media_harness::talker::Talker;
use media_relay::RelayHandle;
use media_relay_core::{Notice, RelayConfig};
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

/// Alice's offer: one PCMU stream received at [`ALICE_MEDIA`].
pub const OFFER: &str = "v=0\r\no=alice 2890844526 2890844526 IN IP4 192.0.2.10\r\ns=-\r\n\
                         c=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 49170 RTP/AVP 0\r\n";
/// Bob's answer: the stream received at [`BOB_MEDIA`].
pub const ANSWER: &str = "v=0\r\no=bob 2808844564 2808844564 IN IP4 198.51.100.20\r\ns=-\r\n\
                          c=IN IP4 198.51.100.20\r\nt=0 0\r\nm=audio 5004 RTP/AVP 0\r\n";

pub struct Anchored {
    pub scene: B2buaScene,
    pub relay: RelayHandle,
    pub anchor: RelayAnchor,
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
        let anchor = RelayAnchor::spawn(relay.clone(), RELAY_IP);
        let port = port(anchor.clone());
        let scene = B2buaScene::on_harness(h, |bob_port| build(bob_port).anchor(port)).await;
        Self { scene, relay, anchor, _notices: notices }
    }

    pub async fn talker(&self, name: &str, addr: &str) -> Talker {
        let (endpoint, _) = self.scene.h.bind_peer(name, addr).await;
        Talker::new(endpoint)
    }

    /// The relay's address of local port `port`.
    pub fn at(&self, port: u16) -> SocketAddr {
        SocketAddr::new(RELAY_IP, port)
    }

    /// The sessions the relay holds now.
    pub async fn sessions(&self) -> usize {
        self.relay.status().await.unwrap().counters.sessions
    }

    /// Assert that the anchor met no refusal, close the relay, then finish
    /// the scene: every call reaped, the RFC audit gated, and the layer
    /// audit's verdict asserted.
    pub async fn finish(self) -> RunReport {
        self.finish_leaving(LimiterLeak::default()).await
    }

    /// [`finish`](Self::finish) for a scenario that leaves the limiter holds
    /// `leak` behind.
    pub async fn finish_leaving(self, leak: LimiterLeak) -> RunReport {
        assert_eq!(self.anchor.refused(), 0, "the relay took every command");
        self.relay.close().await.unwrap();
        let report = self.scene.finish_leaving(leak).await;
        assert!(report.audit.is_ok(), "layer audit: {:?}", report.audit);
        report
    }
}
