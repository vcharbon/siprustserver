//! The scene every relay test plays on: a `scenario_harness::Harness` (its
//! recording simulated fabric, 100 ms a hop, and its paused clock), a relay
//! bound on that same recorded fabric, and the parties' addresses (RFC 5737).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use media_relay::RelayHandle;
use media_relay_core::{FarAddress, Notice, PortPair, RelayConfig, SessionId, Side};
use scenario_harness::{Harness, MediaElement};
use sip_net::SignalingNetwork;
use tokio::sync::mpsc::UnboundedReceiver;

use media_harness::player::{Player, PlayerConfig};
use media_harness::SendLedger;

pub const RELAY_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
pub const ALICE: &str = "192.0.2.10:49170";
pub const BOB: &str = "198.51.100.20:5004";
/// The party of a later session.
pub const CAROL: &str = "192.0.2.30:49170";
pub const MALLORY: &str = "192.0.2.66:40000";
pub const FIRST_PORT: u16 = 30000;
pub const PAIRS: u16 = 8;
pub const INACTIVITY: Duration = Duration::from_secs(30);
/// One hop of the harness's fabric.
pub const HOP: Duration = Duration::from_millis(100);
pub const SESSION: SessionId = SessionId(1);

/// `sends` watches every player the scene binds: a send one of them could
/// not make fails the test at the scene's finish or drop, unless the test
/// declares it. `element` is the relay as the media rules see it: its
/// ports, and the pairs each call's sides make.
pub struct Scene {
    pub h: Harness,
    pub element: MediaElement,
    pub relay: RelayHandle,
    pub notices: UnboundedReceiver<Notice>,
    pub sends: SendLedger,
}

/// The relay as an element of the harness's media plane.
pub fn relay_element(h: &Harness) -> MediaElement {
    h.media_element("relay")
}

/// The relay element's network: the recording's media view under the
/// paranoid decorator, where the relay binds its ports and the players
/// theirs, so what crosses between them is the run's media plane.
pub fn recorded(h: &Harness) -> Arc<dyn SignalingNetwork> {
    relay_element(h).network()
}

impl Scene {
    /// A relay of [`PAIRS`] pairs.
    pub fn new(name: &str) -> Self {
        Self::with_pairs(name, PAIRS)
    }

    /// A relay of `pairs` pairs from [`FIRST_PORT`].
    pub fn with_pairs(name: &str, pairs: u16) -> Self {
        Self::on(Harness::new(name), pairs)
    }

    /// A relay of `pairs` pairs from [`FIRST_PORT`] on the recorded fabric of
    /// `h`.
    pub fn on(h: Harness, pairs: u16) -> Self {
        let config = RelayConfig::new(RELAY_IP, FIRST_PORT, pairs, INACTIVITY).unwrap();
        let element = relay_element(&h);
        let (relay, notices) = media_relay::spawn(element.network(), config);
        Self { h, element, relay, notices, sends: SendLedger::default() }
    }

    /// A player named `name` bound at `addr`, watched by [`sends`](Self::sends).
    pub async fn player(&self, name: &str, addr: &str) -> Player {
        let (endpoint, _) = self.h.bind_media_peer(name, addr).await;
        let player =
            Player::new(endpoint, PlayerConfig::for_address(addr.parse().unwrap())).unwrap();
        self.sends.watch(name, &player);
        player
    }

    /// A player named `name` bound as a pair, RTP at `addr` and RTCP on the
    /// port above (RFC 3550 §11), playing by `config`, watched by
    /// [`sends`](Self::sends).
    pub async fn paired(&self, name: &str, addr: &str, config: PlayerConfig) -> Player {
        let rtp: SocketAddr = addr.parse().unwrap();
        let rtcp = SocketAddr::new(rtp.ip(), rtp.port() + 1).to_string();
        let (rtp_endpoint, _) = self.h.bind_media_peer(name, addr).await;
        let (rtcp_endpoint, _) = self.h.bind_media_peer(format!("{name}-rtcp"), &rtcp).await;
        let player = Player::with_rtcp(rtp_endpoint, rtcp_endpoint, config).unwrap();
        self.sends.watch(name, &player);
        player
    }

    /// Both sides of `session` allocated, side A facing Alice and side B
    /// facing Bob, each far address stated as the party's SDP would.
    pub async fn call(&self, session: SessionId) -> (PortPair, PortPair) {
        self.call_between(session, ALICE, BOB).await
    }

    /// Both sides of `session` allocated, side A facing `a_party` and side B
    /// facing `b_party`, each far address stated as the party's SDP would,
    /// and the two sides' RTP ports and RTCP ports paired.
    pub async fn call_between(
        &self,
        session: SessionId,
        a_party: &str,
        b_party: &str,
    ) -> (PortPair, PortPair) {
        let a = self.relay.allocate(session, Side::A).await.unwrap();
        let b = self.relay.allocate(session, Side::B).await.unwrap();
        self.element.pair(self.at(a.rtp), self.at(b.rtp));
        self.element.pair(self.at(a.rtcp), self.at(b.rtcp));
        self.relay
            .expect_far(session, Side::A, FarAddress::new(a_party.parse().unwrap()))
            .await
            .unwrap();
        self.relay
            .expect_far(session, Side::B, FarAddress::new(b_party.parse().unwrap()))
            .await
            .unwrap();
        (a, b)
    }

    /// The relay's address of local port `port`.
    pub fn at(&self, port: u16) -> SocketAddr {
        SocketAddr::new(RELAY_IP, port)
    }

    /// Assert that no player met a refused send but those declared, close
    /// the relay and finish the harness; the layer audit's verdict is on the
    /// report.
    pub async fn finish(self) -> scenario_harness::run::RunReport {
        self.sends.check();
        self.relay.close().await.unwrap();
        self.h.finish().await
    }
}
