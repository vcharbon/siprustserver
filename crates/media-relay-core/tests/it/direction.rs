//! A side's stated direction decides what the relay sends its party: RTP
//! only while the party receives (`sendrecv`, `recvonly`), RTCP whatever its
//! direction (RFC 3264 §5.1, §6.1). RTP withheld is counted on the side it
//! arrived on, in its `received` and as withheld, and is no activity. What a
//! party sends against its own direction is forwarded.

use media_relay_core::{
    Direction, DropReason, FarAddress, FarChange, Flow, Notice, PortPair, Side,
};

use crate::relay::{Relay, Verdict};
use crate::support::{
    addr, at_ms, call, ALICE, ALICE_RTCP, BOB_STATED, BOB_STATED_RTCP, INACTIVITY, RTCP_LEN,
    RTP_LEN, SESSION,
};

/// [`call`], alice's side then stated `direction`.
fn alice_states(direction: Direction) -> (Relay, PortPair, PortPair) {
    let (mut relay, a, b) = call();
    let far = FarAddress::new(addr(ALICE)).with_direction(direction);
    assert_eq!(relay.expect_far(SESSION, Side::A, far, at_ms(0)), Ok(FarChange::Changed));
    (relay, a, b)
}

#[test]
fn rtp_toward_a_party_that_receives_nothing_is_withheld_and_counted_where_it_arrived() {
    for direction in [Direction::SendOnly, Direction::Inactive] {
        let (mut relay, _, b) = alice_states(direction);
        let bob = relay.on_datagram(b.rtp, addr(BOB_STATED), RTP_LEN, at_ms(20));
        assert_eq!(bob, Verdict::Drop(DropReason::Withheld), "{direction:?}");
        let session = relay.query(SESSION).unwrap();
        let (alice_side, bob_side) =
            (session.side(Side::A).unwrap().counters, session.side(Side::B).unwrap().counters);
        assert_eq!(bob_side.received, Flow { packets: 1, bytes: 172 }, "{direction:?}");
        assert_eq!(bob_side.dropped_withheld, 1, "{direction:?}");
        assert_eq!(alice_side.sent, Flow::default(), "{direction:?}");
        assert_eq!(alice_side.dropped_withheld, 0, "{direction:?}");
        assert_eq!(session.last_activity, at_ms(0), "withheld RTP is no activity: {direction:?}");
    }
}

#[test]
fn rtp_from_a_party_that_receives_nothing_still_reaches_the_other_party() {
    let (mut relay, a, b) = alice_states(Direction::SendOnly);
    let alice = relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(20));
    assert_eq!(alice, Verdict::Forward { from: b.rtp, to: addr(BOB_STATED) });
}

#[test]
fn rtp_toward_a_party_that_receives_only_is_forwarded_and_so_is_what_it_sends() {
    let (mut relay, a, b) = alice_states(Direction::RecvOnly);
    let bob = relay.on_datagram(b.rtp, addr(BOB_STATED), RTP_LEN, at_ms(20));
    assert_eq!(bob, Verdict::Forward { from: a.rtp, to: addr(ALICE) });
    let alice = relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(30));
    assert_eq!(alice, Verdict::Forward { from: b.rtp, to: addr(BOB_STATED) }, "against her own");
}

#[test]
fn rtcp_crosses_both_ways_whatever_the_direction() {
    for direction in [Direction::SendOnly, Direction::RecvOnly, Direction::Inactive] {
        let (mut relay, a, b) = alice_states(direction);
        let bob = relay.on_datagram(b.rtcp, addr(BOB_STATED_RTCP), RTCP_LEN, at_ms(20));
        assert_eq!(bob, Verdict::Forward { from: a.rtcp, to: addr(ALICE_RTCP) }, "{direction:?}");
        let alice = relay.on_datagram(a.rtcp, addr(ALICE_RTCP), RTCP_LEN, at_ms(30));
        assert_eq!(
            alice,
            Verdict::Forward { from: b.rtcp, to: addr(BOB_STATED_RTCP) },
            "{direction:?}"
        );
    }
}

#[test]
fn a_statement_changing_only_the_direction_changes_what_the_party_is_sent() {
    let (mut relay, a, b) = alice_states(Direction::SendOnly);
    let held = relay.on_datagram(b.rtp, addr(BOB_STATED), RTP_LEN, at_ms(20));
    assert_eq!(held, Verdict::Drop(DropReason::Withheld));
    let resumed = FarAddress::new(addr(ALICE));
    assert_eq!(relay.expect_far(SESSION, Side::A, resumed, at_ms(25)), Ok(FarChange::Changed));
    assert_eq!(relay.expect_far(SESSION, Side::A, resumed, at_ms(25)), Ok(FarChange::Unchanged));
    let bob = relay.on_datagram(b.rtp, addr(BOB_STATED), RTP_LEN, at_ms(30));
    assert_eq!(bob, Verdict::Forward { from: a.rtp, to: addr(ALICE) });
}

#[test]
fn a_session_whose_only_rtp_is_withheld_raises_its_inactivity_notice() {
    let (mut relay, _, b) = alice_states(Direction::Inactive);
    for sent_ms in (0..30_000).step_by(1_000) {
        relay.on_datagram(b.rtp, addr(BOB_STATED), RTP_LEN, at_ms(sent_ms));
    }
    let notices = relay.poll_inactivity(INACTIVITY);
    assert_eq!(notices, vec![Notice::Inactive { session: SESSION, idle_since: at_ms(0) }]);
}
