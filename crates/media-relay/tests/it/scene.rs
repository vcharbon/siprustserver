//! The scene every relay test plays on: a `scenario_harness::Harness` (its
//! recording simulated fabric, 100 ms a hop, and its paused clock), a relay
//! bound on that same recorded fabric, and the parties' addresses (RFC 5737).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use media_relay::{ExpectFarFailure, RelayHandle, RelayNotice};
use media_relay_core::{FarAddress, FarChange, PortPair, RelayConfig, SessionId, Side};
use scenario_harness::faulty_relay::{faulty, Fault};
use scenario_harness::{Harness, MediaElement};
use sip_net::SignalingNetwork;
use tokio::sync::mpsc::Receiver;

use media_harness::player::{Player, PlayerConfig};

use crate::door::{DoorNetwork, Parties};
use crate::keyring::{Keyring, Media};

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

/// `element` is the relay as the media rules see it: its ports, and the
/// pairs each call's sides make. Every player the scene binds is watched by
/// the run's ledger: a send one of them could not make fails the test at the
/// scene's finish or drop.
pub struct Scene {
    pub h: Harness,
    pub element: MediaElement,
    pub relay: RelayHandle,
    pub notices: Receiver<RelayNotice>,
    pub keys: Keyring,
    parties: Parties,
}

/// The fault that leaves every datagram of the relay's ports as it is.
struct Forwards;

impl Fault for Forwards {}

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

    /// A relay of [`PAIRS`] pairs, its sides crossing as `media` says.
    pub fn of(media: Media, name: &str) -> Self {
        Self::sized(media, name, PAIRS)
    }

    /// [`of`](Self::of), the relay having `pairs` pairs.
    pub fn sized(media: Media, name: &str, pairs: u16) -> Self {
        let name = match media {
            Media::Clear => name.to_owned(),
            Media::Secured => format!("{name}-secured"),
        };
        Self { keys: Keyring::new(media), ..Self::with_pairs(&name, pairs) }
    }

    /// A relay of `pairs` pairs from [`FIRST_PORT`] on the recorded fabric of
    /// `h`, its run holding the strict quality of a simulated relay
    /// ([`Harness::simulated_relay`]).
    pub fn on(h: Harness, pairs: u16) -> Self {
        Self::through(h, pairs, Arc::new(Forwards))
    }

    /// [`on`](Self::on), the relay binding its ports through `fault`.
    pub fn through(h: Harness, pairs: u16, fault: Arc<dyn Fault>) -> Self {
        h.simulated_relay();
        let config = RelayConfig::new(RELAY_IP, FIRST_PORT, pairs, INACTIVITY).unwrap();
        let element = relay_element(&h);
        let (inner, parties) = (faulty(element.network(), fault), Parties::default());
        let network = Arc::new(DoorNetwork { inner, parties: parties.clone() });
        let (relay, notices) = media_relay::spawn(network, config);
        Self { h, element, relay, notices, keys: Keyring::new(Media::Clear), parties }
    }

    /// A player named `name` bound at `addr`.
    pub async fn player(&self, name: &str, addr: &str) -> Player {
        self.h.media_player(name, addr).await
    }

    /// A player named `name` bound as a pair, RTP at `addr` and RTCP on the
    /// port above (RFC 3550 §11), playing by `config`.
    pub async fn paired(&self, name: &str, addr: &str, config: PlayerConfig) -> Player {
        self.h.media_player_with_rtcp(name, addr, config).await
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
        let a = self.open(session, "scene", Side::A).await;
        let b = self.open(session, "scene", Side::B).await;
        self.element.pair(self.at(a.rtp), self.at(b.rtp));
        self.element.pair(self.at(a.rtcp), self.at(b.rtcp));
        for (side, party) in [(Side::A, a_party), (Side::B, b_party)] {
            self.state(session, side, FarAddress::new(party.parse().unwrap())).await.unwrap();
        }
        (a, b)
    }

    /// `side` of `session` opened under `name`, its party told its keys.
    pub async fn open(&self, session: SessionId, name: &str, side: Side) -> PortPair {
        let ports = self.keys.open(&self.relay, session, name, side).await;
        self.parties.key(ports, self.keys.keys(session, side));
        ports
    }

    /// State `side` of `session` at `far`, with its keys where it is secured.
    pub async fn state(
        &self,
        session: SessionId,
        side: Side,
        far: FarAddress,
    ) -> Result<FarChange, ExpectFarFailure> {
        self.state_notifying(session, side, far, None).await
    }

    /// [`state`](Self::state), the session's notices addressed to `notices`.
    pub async fn state_notifying(
        &self,
        session: SessionId,
        side: Side,
        far: FarAddress,
        notices: Option<&str>,
    ) -> Result<FarChange, ExpectFarFailure> {
        self.keys.state_notifying(&self.relay, session, side, far, notices).await
    }

    /// The relay's address of local port `port`.
    pub fn at(&self, port: u16) -> SocketAddr {
        SocketAddr::new(RELAY_IP, port)
    }

    /// Close the relay and finish the harness, no player's refused send
    /// undeclared; the layer audit's verdict is on the report.
    pub async fn finish(self) -> scenario_harness::run::RunReport {
        self.relay.close().await.unwrap();
        self.h.finish().await
    }
}
