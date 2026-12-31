//! The parties and the relay the rule tests share.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use media_relay_core::{
    ExpectFarError, FarAddress, FarChange, PortPair, RelayConfig, SessionId, Side,
};

use crate::relay::Relay;

/// Alice's RTP address, the one her SDP states.
pub const ALICE: &str = "192.0.2.10:49170";
/// Alice's RTCP address, her RTP port plus one.
pub const ALICE_RTCP: &str = "192.0.2.10:49171";
/// Bob's RTP address as his SDP states it.
pub const BOB_STATED: &str = "198.51.100.20:5004";
/// Bob's RTCP address, his stated RTP port plus one.
pub const BOB_STATED_RTCP: &str = "198.51.100.20:5005";
/// Another port of Bob's IP: where a party behind an address translator
/// sends from.
pub const BOB_OTHER_PORT: &str = "198.51.100.20:61000";
/// Carol's RTP address, the one her SDP states: the party of a later session.
pub const CAROL: &str = "192.0.2.30:49170";
/// Carol's RTCP address, her RTP port plus one.
pub const CAROL_RTCP: &str = "192.0.2.30:49171";
/// A source no controller named.
pub const MALLORY: &str = "203.0.113.66:49170";

/// The IP the relay's ports are on.
pub const RELAY_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));

pub const SESSION: SessionId = SessionId(1);
pub const INACTIVITY: Duration = Duration::from_secs(30);
pub const FIRST_PORT: u16 = 30000;
pub const RTP_LEN: usize = 172;
pub const RTCP_LEN: usize = 52;

pub fn addr(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

pub fn at_ms(ms: u64) -> Duration {
    Duration::from_millis(ms)
}

pub fn relay(pairs: u16) -> Relay {
    Relay::new(RelayConfig::new(RELAY_IP, FIRST_PORT, pairs, INACTIVITY).unwrap())
}

/// The relay's address of local port `port`.
pub fn relay_at(port: u16) -> SocketAddr {
    SocketAddr::new(RELAY_IP, port)
}

/// `side` of [`SESSION`] stated `far` at `at`.
pub fn state(
    relay: &mut Relay,
    side: Side,
    far: FarAddress,
    at: Duration,
) -> Result<FarChange, ExpectFarError> {
    relay.expect_far(SESSION, side, far, at)
}

/// A relay of 4 pairs with both sides of [`SESSION`] allocated at 0 and each
/// far address stated as its party's SDP states it.
pub fn call() -> (Relay, PortPair, PortPair) {
    call_with(4)
}

/// [`call`] on a relay of `pairs` pairs: with 2, the range is full and a
/// released session's pairs are the next ones handed out.
pub fn call_with(pairs: u16) -> (Relay, PortPair, PortPair) {
    let mut relay = relay(pairs);
    let a = relay.allocate(SESSION, Side::A, at_ms(0)).unwrap();
    let b = relay.allocate(SESSION, Side::B, at_ms(0)).unwrap();
    state(&mut relay, Side::A, FarAddress::new(addr(ALICE)), at_ms(0)).unwrap();
    state(&mut relay, Side::B, FarAddress::new(addr(BOB_STATED)), at_ms(0)).unwrap();
    (relay, a, b)
}
