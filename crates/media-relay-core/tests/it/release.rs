//! A release answers the session's last report and frees its pairs; a repeat
//! is harmless and says so; a datagram to a released port is dropped and
//! counted.

use media_relay_core::{DropReason, Flow, Release, Side};

use crate::relay::Verdict;
use crate::support::{
    addr, at_ms, call, call_with, ALICE, BOB_STATED, BOB_STATED_RTCP, RTP_LEN, SESSION,
};

#[test]
fn a_release_answers_the_last_counters_and_a_repeat_says_nothing_was_held() {
    let (mut relay, a, b) = call();
    relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(20));
    relay.on_datagram(b.rtp, addr(BOB_STATED), RTP_LEN, at_ms(25));
    let Release::Released(report) = relay.release(SESSION) else {
        panic!("the first release releases");
    };
    let one = Flow { packets: 1, bytes: RTP_LEN as u64 };
    let side_a = report.side(Side::A).unwrap();
    assert_eq!((side_a.ports.pair, side_a.counters.received, side_a.counters.sent), (a, one, one));
    assert_eq!(report.side(Side::B).unwrap().ports.pair, b);
    assert_eq!(relay.release(SESSION), Release::NotHeld);
    assert!(relay.query(SESSION).is_none());
    let counters = relay.counters();
    assert_eq!((counters.sessions, counters.free_pairs), (0, 4));
}

#[test]
fn a_datagram_to_a_released_port_is_an_unknown_port() {
    let (mut relay, a, b) = call();
    relay.release(SESSION);
    assert_eq!(
        relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(20)),
        Verdict::Drop(DropReason::UnknownPort)
    );
    assert_eq!(
        relay.on_datagram(b.rtcp, addr(BOB_STATED_RTCP), RTP_LEN, at_ms(20)),
        Verdict::Drop(DropReason::UnknownPort)
    );
    assert_eq!(relay.counters().dropped_unknown_port, 2);
}

#[test]
fn a_released_sessions_pairs_go_to_the_next_session_with_nothing_stated() {
    let (mut relay, a, _) = call_with(2);
    relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(20));
    relay.release(SESSION);
    let next = media_relay_core::SessionId(2);
    let reused = relay.allocate(next, Side::A, at_ms(40)).unwrap();
    assert_eq!(reused, a);
    let side = *relay.query(next).unwrap().side(Side::A).unwrap();
    assert_eq!(side.stated, None);
    assert_eq!(side.counters, Default::default());
    let former = relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(50));
    assert_eq!(former, Verdict::Drop(DropReason::NotStated));
}
