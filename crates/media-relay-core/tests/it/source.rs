//! A side's ports hear only the far address its controller stated: a
//! datagram from any other source, another port of the stated IP included, is
//! dropped and counted, and moves nothing; before a far address is stated,
//! the side hears no one.

use media_relay_core::{DropReason, FarAddress, FarChange, Flow, Side};

use crate::relay::Verdict;
use crate::support::{
    addr, at_ms, call, relay, ALICE, ALICE_RTCP, BOB_OTHER_PORT, BOB_STATED, MALLORY, RTCP_LEN,
    RTP_LEN, SESSION,
};

#[test]
fn a_datagram_from_a_foreign_source_is_dropped_and_counted_on_its_side() {
    let (mut relay, a, b) = call();
    relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(20));
    let intruder = relay.on_datagram(a.rtp, addr(MALLORY), RTP_LEN, at_ms(30));
    assert_eq!(intruder, Verdict::Drop(DropReason::StrictSource));
    let still = relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(40));
    assert_eq!(still, Verdict::Forward { from: b.rtp, to: addr(BOB_STATED) });
    let report = relay.query(SESSION).unwrap();
    let side_a = report.side(Side::A).unwrap();
    assert_eq!(side_a.counters.dropped_strict_source, 1);
    assert_eq!(side_a.counters.received.packets, 2);
    assert_eq!(report.side(Side::B).unwrap().counters.sent.packets, 2);
}

#[test]
fn another_port_of_the_stated_ip_is_dropped_and_never_displaces_the_stated_party() {
    let (mut relay, a, b) = call();
    let translated = relay.on_datagram(b.rtp, addr(BOB_OTHER_PORT), RTP_LEN, at_ms(20));
    assert_eq!(translated, Verdict::Drop(DropReason::StrictSource), "never forwarded to alice");
    let alice = relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(25));
    assert_eq!(alice, Verdict::Forward { from: b.rtp, to: addr(BOB_STATED) });
    let bob = relay.on_datagram(b.rtp, addr(BOB_STATED), RTP_LEN, at_ms(30));
    assert_eq!(bob, Verdict::Forward { from: a.rtp, to: addr(ALICE) });
    for t in [40, 1_000, 60_000] {
        let again = relay.on_datagram(b.rtp, addr(BOB_OTHER_PORT), RTP_LEN, at_ms(t));
        assert_eq!(again, Verdict::Drop(DropReason::StrictSource));
        let alice = relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(t));
        assert_eq!(alice, Verdict::Forward { from: b.rtp, to: addr(BOB_STATED) });
    }
    let side_b = *relay.query(SESSION).unwrap().side(Side::B).unwrap();
    assert_eq!(side_b.counters.dropped_strict_source, 4);
    assert_eq!(side_b.counters.received.packets, 1);
}

#[test]
fn a_side_whose_far_address_is_not_stated_hears_no_one() {
    let mut relay = relay(4);
    let a = relay.allocate(SESSION, Side::A, at_ms(0)).unwrap();
    let b = relay.allocate(SESSION, Side::B, at_ms(0)).unwrap();
    relay.expect_far(SESSION, Side::B, FarAddress::new(addr(BOB_STATED)), at_ms(0)).unwrap();
    let unstated = relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(20));
    assert_eq!(unstated, Verdict::Drop(DropReason::NotStated));
    let rtcp = relay.on_datagram(a.rtcp, addr(ALICE_RTCP), RTCP_LEN, at_ms(25));
    assert_eq!(rtcp, Verdict::Drop(DropReason::NotStated));
    let side_a = *relay.query(SESSION).unwrap().side(Side::A).unwrap();
    assert_eq!(side_a.counters.received, Flow::default(), "the side took nothing");
    assert_eq!((side_a.counters.dropped_not_stated, side_a.counters.dropped_strict_source), (2, 0));
    let toward_a = relay.on_datagram(b.rtp, addr(BOB_STATED), RTP_LEN, at_ms(30));
    assert_eq!(toward_a, Verdict::Drop(DropReason::NoDestination), "toward a side not stated");

    relay.expect_far(SESSION, Side::A, FarAddress::new(addr(ALICE)), at_ms(35)).unwrap();
    let stated = relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(40));
    assert_eq!(stated, Verdict::Forward { from: b.rtp, to: addr(BOB_STATED) });
}

#[test]
fn the_same_far_address_restated_changes_nothing() {
    let (mut relay, a, _) = call();
    relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(20));
    let change =
        relay.expect_far(SESSION, Side::A, FarAddress::new(addr(ALICE)), at_ms(25)).unwrap();
    assert_eq!(change, FarChange::Unchanged);
    let intruder = relay.on_datagram(a.rtp, addr(MALLORY), RTP_LEN, at_ms(30));
    assert_eq!(intruder, Verdict::Drop(DropReason::StrictSource));
}

#[test]
fn stating_a_far_address_on_a_side_not_held_is_refused() {
    let (mut relay, _, _) = call();
    let unknown = media_relay_core::SessionId(9);
    let refused = relay.expect_far(unknown, Side::A, FarAddress::new(addr(ALICE)), at_ms(0));
    assert_eq!(refused, Err(media_relay_core::ExpectFarError::NotHeld(unknown)));
}
