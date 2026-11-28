//! The parties of the player's tests on the simulated fabric (RFC 5737
//! addresses), a hop of 10 ms, under the paused clock.

use std::net::SocketAddr;
use std::time::Duration;

use rtp_player::{Player, PlayerConfig};
use sip_net::{BindUdpOpts, SignalingNetwork};
use sip_net_testkit::SimulatedSignalingNetwork;

pub const ALICE: &str = "192.0.2.10:49170";
pub const BOB: &str = "198.51.100.20:5004";
pub const CAROL: &str = "192.0.2.30:6000";
pub const HOP: Duration = Duration::from_millis(10);
pub const REPORTS: Duration = Duration::from_secs(1);

pub fn addr(party: &str) -> SocketAddr {
    party.parse().unwrap()
}

pub fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

pub fn fabric() -> SimulatedSignalingNetwork {
    SimulatedSignalingNetwork::new(HOP.as_millis() as u64)
}

/// A player bound as a pair at `party`, reporting every [`REPORTS`] under
/// the CNAME `cname`.
pub async fn paired(net: &SimulatedSignalingNetwork, party: &str, cname: &str) -> Player {
    let config = PlayerConfig::for_address(addr(party)).with_reports(REPORTS, cname);
    Player::bind(net, addr(party), config).await.unwrap()
}

/// A player on one endpoint at `party`, sending no RTCP.
pub async fn single(net: &SimulatedSignalingNetwork, party: &str) -> Player {
    let endpoint = net.bind_udp(BindUdpOpts::new(addr(party), 1024)).await.unwrap();
    Player::new(endpoint, PlayerConfig::for_address(addr(party))).unwrap()
}

/// Move the paused clock by `d`, each timer inside firing at its instant.
pub async fn advance(d: Duration) {
    sip_clock::testkit::advance_settled(d).await;
}
