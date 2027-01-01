//! A side's RTCP port hears only the side's stated RTCP address (the explicit
//! one, on any IP, else the stated RTP port plus one), with or without RTP,
//! and the other side's RTCP goes there.

use media_relay_core::{DropReason, FarAddress, Flow, Side};

use crate::relay::Verdict;
use crate::support::{
    addr, at_ms, call, ALICE, ALICE_RTCP, BOB_STATED, BOB_STATED_RTCP, MALLORY, RTCP_LEN, RTP_LEN,
    SESSION,
};

#[test]
fn rtcp_crosses_both_ways_from_the_stated_rtcp_addresses_before_any_rtp() {
    let (mut relay, a, b) = call();
    let alice = relay.on_datagram(a.rtcp, addr(ALICE_RTCP), RTCP_LEN, at_ms(10));
    assert_eq!(alice, Verdict::Forward { from: b.rtcp, to: addr(BOB_STATED_RTCP) });
    let bob = relay.on_datagram(b.rtcp, addr(BOB_STATED_RTCP), RTCP_LEN, at_ms(20));
    assert_eq!(bob, Verdict::Forward { from: a.rtcp, to: addr(ALICE_RTCP) });
    let from_mallory = relay.on_datagram(a.rtcp, addr(MALLORY), RTCP_LEN, at_ms(25));
    assert_eq!(from_mallory, Verdict::Drop(DropReason::StrictSource));
    let side_a = *relay.query(SESSION).unwrap().side(Side::A).unwrap();
    assert_eq!((side_a.counters.received.packets, side_a.counters.sent.packets), (1, 1));
    assert_eq!(side_a.counters.dropped_strict_source, 1);
}

#[test]
fn rtcp_from_another_port_of_the_stated_ip_is_dropped_and_moves_nothing() {
    let (mut relay, a, b) = call();
    relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(20));
    relay.on_datagram(a.rtcp, addr(ALICE_RTCP), RTCP_LEN, at_ms(25));
    let cotenant = relay.on_datagram(a.rtcp, addr("192.0.2.10:40001"), RTCP_LEN, at_ms(30));
    assert_eq!(cotenant, Verdict::Drop(DropReason::StrictSource));
    let bob = relay.on_datagram(b.rtcp, addr(BOB_STATED_RTCP), RTCP_LEN, at_ms(35));
    assert_eq!(bob, Verdict::Forward { from: a.rtcp, to: addr(ALICE_RTCP) });
}

#[test]
fn an_explicit_rtcp_address_on_another_ip_is_heard_and_answered() {
    let (mut relay, a, b) = call();
    let rtcp = addr("192.0.2.99:6000");
    let far = FarAddress { rtcp: Some(rtcp), ..FarAddress::new(addr(ALICE)) };
    relay.expect_far(SESSION, Side::A, far, at_ms(0)).unwrap();
    relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(20));
    let alice = relay.on_datagram(a.rtcp, rtcp, RTCP_LEN, at_ms(25));
    assert_eq!(alice, Verdict::Forward { from: b.rtcp, to: addr(BOB_STATED_RTCP) });
    let beside_rtp = relay.on_datagram(a.rtcp, addr(ALICE_RTCP), RTCP_LEN, at_ms(30));
    assert_eq!(beside_rtp, Verdict::Drop(DropReason::StrictSource), "the RTP port plus one");
    let bob = relay.on_datagram(b.rtcp, addr(BOB_STATED_RTCP), RTCP_LEN, at_ms(35));
    assert_eq!(bob, Verdict::Forward { from: a.rtcp, to: rtcp });
}

#[test]
fn a_recvonly_sides_rtcp_reaches_the_other_side_while_only_the_other_sends_rtp() {
    let (mut relay, a, b) = call();
    let mut reports = 0;
    for t in (0..1_500u64).map(|i| i * 20 + 10) {
        let rtp = relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(t));
        assert_eq!(rtp, Verdict::Forward { from: b.rtp, to: addr(BOB_STATED) });
        if t % 5_000 == 10 {
            let report = relay.on_datagram(b.rtcp, addr(BOB_STATED_RTCP), RTCP_LEN, at_ms(t));
            assert_eq!(report, Verdict::Forward { from: a.rtcp, to: addr(ALICE_RTCP) });
            reports += 1;
        }
    }
    let side_b = *relay.query(SESSION).unwrap().side(Side::B).unwrap();
    assert_eq!(reports, 6);
    assert_eq!(side_b.counters.received.packets, reports, "bob sent RTCP alone");
    assert_eq!(side_b.counters.sent.packets, 1_500);
}

#[test]
fn a_side_with_no_rtcp_address_hears_no_rtcp_and_is_sent_none() {
    let (mut relay, a, b) = call();
    let last_port = addr("192.0.2.10:65535");
    relay.expect_far(SESSION, Side::A, FarAddress::new(last_port), at_ms(0)).unwrap();
    let from_a = relay.on_datagram(a.rtcp, addr("192.0.2.10:65534"), RTCP_LEN, at_ms(20));
    assert_eq!(from_a, Verdict::Drop(DropReason::StrictSource));
    let toward_a = relay.on_datagram(b.rtcp, addr(BOB_STATED_RTCP), RTCP_LEN, at_ms(25));
    assert_eq!(toward_a, Verdict::Drop(DropReason::NoDestination));
    let rtp = relay.on_datagram(a.rtp, last_port, RTP_LEN, at_ms(30));
    assert_eq!(rtp, Verdict::Forward { from: b.rtp, to: addr(BOB_STATED) });
}

#[test]
fn rtcp_is_counted_apart_by_the_port_it_crosses_in_the_clear() {
    let (mut relay, a, b) = call();
    relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(10));
    relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(30));
    relay.on_datagram(a.rtcp, addr(ALICE_RTCP), RTCP_LEN, at_ms(40));
    relay.on_datagram(b.rtcp, addr(BOB_STATED_RTCP), RTCP_LEN, at_ms(50));
    let report = relay.query(SESSION).unwrap();
    let [side_a, side_b] = [Side::A, Side::B].map(|side| report.side(side).unwrap().counters);
    let one = Flow { packets: 1, bytes: RTCP_LEN as u64 };
    let all = Flow { packets: 3, bytes: (2 * RTP_LEN + RTCP_LEN) as u64 };
    assert_eq!((side_a.received, side_a.received_rtcp), (all, one));
    assert_eq!((side_b.sent, side_b.sent_rtcp), (all, one));
    assert_eq!((side_b.received_rtcp, side_a.sent_rtcp), (one, one));
}
