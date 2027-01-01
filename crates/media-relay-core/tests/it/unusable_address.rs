//! The addresses a relay neither hears nor sends to, stated or learned: its
//! own, the unspecified one, multicast, broadcast, and any on port 0. A
//! datagram sent to one comes back, reaches no one or reaches many.

use std::net::SocketAddr;

use media_relay_core::{Direction, DropReason, FarAddress, FarChange, RelayConfig, Side, Source};

use crate::relay::Verdict;
use crate::support::{
    addr, at_ms, call, state, ALICE, BOB_OTHER_PORT, BOB_STATED, FIRST_PORT, INACTIVITY, RTCP_LEN,
    RTP_LEN, SESSION,
};

const UNUSABLE: [&str; 11] = [
    "203.0.113.1:30000",
    "203.0.113.1:40000",
    "[::ffff:203.0.113.1]:30000",
    "0.0.0.0:30000",
    "[::]:30000",
    "[::ffff:0.0.0.0]:30000",
    "198.51.100.20:0",
    "224.0.0.1:5004",
    "[ff02::1]:5004",
    "[::ffff:224.0.0.1]:5004",
    "255.255.255.255:5004",
];

#[test]
fn a_learned_side_learns_none_and_learns_its_party_after_it() {
    for unusable in UNUSABLE.map(addr) {
        let (mut relay, a, b) = call();
        let far = FarAddress::new(addr(BOB_STATED)).with_source(Source::Learned);
        state(&mut relay, Side::B, far, at_ms(10)).unwrap();

        let spoofed = relay.on_datagram(b.rtp, unusable, RTP_LEN, at_ms(20));
        assert_eq!(spoofed, Verdict::Drop(DropReason::StrictSource), "{unusable}");
        let side_b = *relay.query(SESSION).unwrap().side(Side::B).unwrap();
        assert_eq!(side_b.learned.rtp, None, "{unusable}");
        assert_eq!(side_b.counters.dropped_strict_source, 1, "{unusable}");
        let alice = relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(30));
        assert_eq!(alice, Verdict::Forward { from: b.rtp, to: addr(BOB_STATED) });
        let party = relay.on_datagram(b.rtp, addr(BOB_OTHER_PORT), RTP_LEN, at_ms(40));
        assert_eq!(party, Verdict::Forward { from: a.rtp, to: addr(ALICE) });
    }
}

#[test]
fn a_statement_of_one_is_refused_and_the_side_keeps_its_party() {
    for unusable in UNUSABLE.map(addr) {
        let rtp = FarAddress { rtcp: None, ..FarAddress::new(unusable) };
        let rtcp = FarAddress { rtcp: Some(unusable), ..FarAddress::new(addr(BOB_STATED)) };
        for far in [rtp, rtcp, rtcp.with_direction(Direction::Inactive)] {
            let (mut relay, a, b) = call();
            assert!(state(&mut relay, Side::B, far, at_ms(10)).is_err(), "{far:?}");
            let alice = relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(20));
            assert_eq!(alice, Verdict::Forward { from: b.rtp, to: addr(BOB_STATED) }, "{far:?}");
        }
    }
}

/// A side closed: the unspecified address, `inactive`, with no RTCP address.
#[test]
fn a_side_is_closed_at_the_unspecified_address_and_nothing_crosses() {
    for nowhere in ["0.0.0.0:9", "[::]:9"].map(addr) {
        let (mut relay, a, b) = call();
        let closed = FarAddress { rtcp: None, ..FarAddress::new(nowhere) }
            .with_direction(Direction::Inactive);
        assert_eq!(state(&mut relay, Side::B, closed, at_ms(10)), Ok(FarChange::Changed));
        let rtp = relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(20));
        assert_eq!(rtp, Verdict::Drop(DropReason::Withheld));
        let alice_rtcp = SocketAddr::new(addr(ALICE).ip(), addr(ALICE).port() + 1);
        let rtcp = relay.on_datagram(a.rtcp, alice_rtcp, RTCP_LEN, at_ms(30));
        assert_eq!(rtcp, Verdict::Drop(DropReason::NoDestination));
        let bob = relay.on_datagram(b.rtp, addr(BOB_STATED), RTP_LEN, at_ms(40));
        assert_eq!(bob, Verdict::Drop(DropReason::StrictSource));
        let learned = closed.with_source(Source::Learned);
        assert!(state(&mut relay, Side::B, learned, at_ms(50)).is_err(), "nowhere to learn");
    }
}

#[test]
fn a_relay_on_the_unspecified_ip_that_names_none_of_its_own_is_refused() {
    for ip in ["0.0.0.0", "::", "::ffff:0.0.0.0"].map(|ip| ip.parse().unwrap()) {
        assert!(RelayConfig::new(ip, FIRST_PORT, 4, INACTIVITY).is_err(), "{ip}");
    }
}
