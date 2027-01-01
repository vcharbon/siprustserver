//! A datagram leaves from the other side's port of its component, toward the
//! other side's stated address of that component; with nowhere to go it is
//! dropped and counted; packets and bytes are counted per side and direction.

use media_relay_core::{DropReason, FarAddress, Flow, SessionId, Side};

use crate::relay::Verdict;
use crate::support::{
    addr, at_ms, call, relay, ALICE, ALICE_RTCP, BOB_STATED, BOB_STATED_RTCP, RTCP_LEN, RTP_LEN,
    SESSION,
};

#[test]
fn rtp_goes_to_the_other_sides_stated_address_both_ways() {
    let (mut relay, a, b) = call();
    let first = relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(20));
    assert_eq!(first, Verdict::Forward { from: b.rtp, to: addr(BOB_STATED) });
    let reply = relay.on_datagram(b.rtp, addr(BOB_STATED), RTP_LEN, at_ms(25));
    assert_eq!(reply, Verdict::Forward { from: a.rtp, to: addr(ALICE) });
}

#[test]
fn rtcp_on_the_odd_port_leaves_from_the_other_sides_odd_port() {
    let (mut relay, a, b) = call();
    let rtcp = relay.on_datagram(a.rtcp, addr(ALICE_RTCP), RTCP_LEN, at_ms(25));
    assert_eq!(rtcp, Verdict::Forward { from: b.rtcp, to: addr(BOB_STATED_RTCP) });
    let back = relay.on_datagram(b.rtcp, addr(BOB_STATED_RTCP), RTCP_LEN, at_ms(30));
    assert_eq!(back, Verdict::Forward { from: a.rtcp, to: addr(ALICE_RTCP) });
}

#[test]
fn a_far_address_on_the_last_port_states_no_rtcp_address() {
    let far = FarAddress::new(addr("198.51.100.20:65535"));
    assert_eq!(far.rtcp, None);
    assert_eq!(FarAddress::new(addr(BOB_STATED)).rtcp, Some(addr(BOB_STATED_RTCP)));
}

#[test]
fn a_datagram_with_no_other_side_is_dropped_and_counted_as_received() {
    let mut relay = relay(4);
    let a = relay.allocate(SESSION, Side::A, at_ms(0)).unwrap();
    relay.expect_far(SESSION, Side::A, FarAddress::new(addr(ALICE)), at_ms(0)).unwrap();
    let verdict = relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(20));
    assert_eq!(verdict, Verdict::Drop(DropReason::NoDestination));
    let side = *relay.query(SESSION).unwrap().side(Side::A).unwrap();
    assert_eq!(side.counters.dropped_no_destination, 1);
    assert_eq!(side.counters.received, Flow { packets: 1, bytes: RTP_LEN as u64 });
}

#[test]
fn packets_and_bytes_are_counted_per_side_and_direction() {
    let (mut relay, a, b) = call();
    for (n, len) in [(0u64, 172usize), (1, 180), (2, 172)] {
        relay.on_datagram(a.rtp, addr(ALICE), len, at_ms(20 * (n + 1)));
    }
    relay.on_datagram(b.rtp, addr(BOB_STATED), 100, at_ms(70));
    let report = relay.query(SESSION).unwrap();
    let a = report.side(Side::A).unwrap().counters;
    let b = report.side(Side::B).unwrap().counters;
    assert_eq!(a.received, Flow { packets: 3, bytes: 524 });
    assert_eq!(b.sent, Flow { packets: 3, bytes: 524 });
    assert_eq!(b.received, Flow { packets: 1, bytes: 100 });
    assert_eq!(a.sent, Flow { packets: 1, bytes: 100 });
}

#[test]
fn a_datagram_to_a_port_outside_the_range_or_unallocated_is_an_unknown_port() {
    let (mut relay, _, _) = call();
    let outside = relay.on_datagram(5060, addr(ALICE), RTP_LEN, at_ms(20));
    let unallocated = relay.on_datagram(30006, addr(ALICE), RTP_LEN, at_ms(20));
    assert_eq!(outside, Verdict::Drop(DropReason::UnknownPort));
    assert_eq!(unallocated, Verdict::Drop(DropReason::UnknownPort));
    assert_eq!(relay.counters().dropped_unknown_port, 2);
    assert!(relay.query(SessionId(2)).is_none());
}
