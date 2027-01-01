//! A released pair handed to the next session hears only that session's
//! stated parties: datagrams of the former party, still arriving, are
//! dropped and reach no one, and the next party is heard from its first
//! datagram.

use media_relay_core::{DropReason, FarAddress, PortPair, Release, SessionId, Side};

use crate::relay::{Relay, Verdict};
use crate::support::{
    addr, at_ms, call_with, ALICE, ALICE_RTCP, BOB_STATED, BOB_STATED_RTCP, CAROL, CAROL_RTCP,
    RTCP_LEN, RTP_LEN, SESSION,
};

const NEXT: SessionId = SessionId(2);

/// A full range of 2 pairs: [`SESSION`] released and [`NEXT`] on its pairs,
/// side A facing Carol and side B facing Bob.
fn next_session_on_the_released_pairs() -> (Relay, PortPair, PortPair) {
    let (mut relay, a1, b1) = call_with(2);
    assert!(matches!(relay.release(SESSION), Release::Released(_)));
    let a = relay.allocate(NEXT, Side::A, at_ms(40)).unwrap();
    let b = relay.allocate(NEXT, Side::B, at_ms(40)).unwrap();
    assert_eq!((a, b), (a1, b1), "the full range hands the pairs out again");
    relay.expect_far(NEXT, Side::A, FarAddress::new(addr(CAROL)), at_ms(40)).unwrap();
    relay.expect_far(NEXT, Side::B, FarAddress::new(addr(BOB_STATED)), at_ms(40)).unwrap();
    (relay, a, b)
}

#[test]
fn the_former_partys_datagrams_on_a_reused_pair_are_dropped_and_reach_no_one() {
    let (mut relay, a, b) = next_session_on_the_released_pairs();
    for t in [50, 70] {
        let stale = relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(t));
        assert_eq!(stale, Verdict::Drop(DropReason::StrictSource), "never forwarded to bob");
    }
    let bob = relay.on_datagram(b.rtp, addr(BOB_STATED), RTP_LEN, at_ms(60));
    assert_eq!(bob, Verdict::Forward { from: a.rtp, to: addr(CAROL) }, "bob's media goes to carol");
    let carol = relay.on_datagram(a.rtp, addr(CAROL), RTP_LEN, at_ms(80));
    assert_eq!(carol, Verdict::Forward { from: b.rtp, to: addr(BOB_STATED) });
    let stale = relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(90));
    assert_eq!(stale, Verdict::Drop(DropReason::StrictSource));

    let report = relay.query(NEXT).unwrap();
    let side_a = report.side(Side::A).unwrap().counters;
    assert_eq!((side_a.received.packets, side_a.dropped_strict_source), (1, 3));
    assert_eq!(report.side(Side::B).unwrap().counters.sent.packets, 1, "carol's alone");
}

#[test]
fn on_a_reused_pair_the_other_sides_rtcp_goes_to_the_next_partys_rtcp_address() {
    let (mut relay, a, b) = next_session_on_the_released_pairs();
    relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(50));
    let stale = relay.on_datagram(a.rtcp, addr(ALICE_RTCP), RTCP_LEN, at_ms(55));
    assert_eq!(stale, Verdict::Drop(DropReason::StrictSource));

    let bob_rtcp = relay.on_datagram(b.rtcp, addr(BOB_STATED_RTCP), RTCP_LEN, at_ms(60));
    assert_eq!(bob_rtcp, Verdict::Forward { from: a.rtcp, to: addr(CAROL_RTCP) });
    let carol_rtcp = relay.on_datagram(a.rtcp, addr(CAROL_RTCP), RTCP_LEN, at_ms(65));
    assert_eq!(carol_rtcp, Verdict::Forward { from: b.rtcp, to: addr(BOB_STATED_RTCP) });
}
