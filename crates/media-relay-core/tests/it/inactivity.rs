//! A session that forwards no datagram for the inactivity time raises a
//! notice, at its deadline, another each inactivity time it stays silent, and
//! stays held. Activity is a datagram forwarded,
//! RTCP as RTP; a datagram dropped for any reason is none. A datagram given
//! at an instant counts for a poll at that instant, and one given an instant
//! older than the last activity moves no deadline back.

use media_relay_core::{DropReason, FarAddress, Notice, SessionId, Side};

use crate::relay::{Relay, Verdict};
use crate::support::{
    addr, at_ms, call, relay, ALICE, ALICE_RTCP, BOB_STATED, BOB_STATED_RTCP, RTCP_LEN, RTP_LEN,
    SESSION,
};

/// [`SESSION`], allocated at 0, given a datagram from `src` on `port` at 0
/// and at 20 s, each dropped for `reason`, raises its notice at the
/// inactivity time, idle since 0, and none before.
fn assert_dropped_datagrams_leave_the_notice_due(
    relay: &mut Relay,
    port: u16,
    src: &str,
    len: usize,
    reason: DropReason,
) {
    for t in [0, 20_000] {
        assert_eq!(relay.on_datagram(port, addr(src), len, at_ms(t)), Verdict::Drop(reason));
    }
    assert!(relay.poll_inactivity(at_ms(29_999)).is_empty());
    let notices = relay.poll_inactivity(at_ms(30_000));
    assert_eq!(notices, vec![Notice::Inactive { session: SESSION, idle_since: at_ms(0) }]);
}

#[test]
fn a_party_whose_other_side_is_never_stated_is_no_activity() {
    let mut relay = relay(4);
    let a = relay.allocate(SESSION, Side::A, at_ms(0)).unwrap();
    relay.allocate(SESSION, Side::B, at_ms(0)).unwrap();
    relay.expect_far(SESSION, Side::A, FarAddress::new(addr(ALICE)), at_ms(0)).unwrap();
    let reason = DropReason::NoDestination;
    assert_dropped_datagrams_leave_the_notice_due(&mut relay, a.rtp, ALICE, RTP_LEN, reason);
}

#[test]
fn a_party_whose_other_side_is_never_allocated_is_no_activity() {
    let mut relay = relay(4);
    let a = relay.allocate(SESSION, Side::A, at_ms(0)).unwrap();
    relay.expect_far(SESSION, Side::A, FarAddress::new(addr(ALICE)), at_ms(0)).unwrap();
    let reason = DropReason::NoDestination;
    assert_dropped_datagrams_leave_the_notice_due(&mut relay, a.rtp, ALICE, RTP_LEN, reason);
}

#[test]
fn rtcp_toward_a_side_with_no_rtcp_address_is_no_activity() {
    let (mut relay, a, _) = call();
    let no_rtcp = FarAddress { rtcp: None, ..FarAddress::new(addr(BOB_STATED)) };
    relay.expect_far(SESSION, Side::B, no_rtcp, at_ms(0)).unwrap();
    let reason = DropReason::NoDestination;
    assert_dropped_datagrams_leave_the_notice_due(&mut relay, a.rtcp, ALICE_RTCP, RTCP_LEN, reason);
}

#[test]
fn the_party_of_a_side_not_stated_is_no_activity() {
    let mut relay = relay(4);
    let a = relay.allocate(SESSION, Side::A, at_ms(0)).unwrap();
    relay.allocate(SESSION, Side::B, at_ms(0)).unwrap();
    relay.expect_far(SESSION, Side::B, FarAddress::new(addr(BOB_STATED)), at_ms(0)).unwrap();
    let reason = DropReason::NotStated;
    assert_dropped_datagrams_leave_the_notice_due(&mut relay, a.rtp, ALICE, RTP_LEN, reason);
}

#[test]
fn rtcp_alone_both_ways_is_activity_and_raises_no_notice_while_it_flows() {
    let (mut relay, a, b) = call();
    for t in (1..=6u64).map(|n| n * 5_000) {
        let alice = relay.on_datagram(a.rtcp, addr(ALICE_RTCP), RTCP_LEN, at_ms(t));
        assert_eq!(alice, Verdict::Forward { from: b.rtcp, to: addr(BOB_STATED_RTCP) });
        let bob = relay.on_datagram(b.rtcp, addr(BOB_STATED_RTCP), RTCP_LEN, at_ms(t));
        assert_eq!(bob, Verdict::Forward { from: a.rtcp, to: addr(ALICE_RTCP) });
        assert!(relay.poll_inactivity(at_ms(t)).is_empty(), "no notice at {t} ms");
    }
    assert!(relay.poll_inactivity(at_ms(59_999)).is_empty());
    let notices = relay.poll_inactivity(at_ms(60_000));
    assert_eq!(notices, vec![Notice::Inactive { session: SESSION, idle_since: at_ms(30_000) }]);
}

#[test]
fn a_datagram_at_the_deadline_given_before_the_poll_there_moves_the_deadline() {
    let (mut relay, a, _) = call();
    relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(30_000));
    assert!(relay.poll_inactivity(at_ms(30_000)).is_empty());
    assert_eq!(relay.next_deadline(), Some(at_ms(60_000)));
    let notices = relay.poll_inactivity(at_ms(60_000));
    assert_eq!(notices, vec![Notice::Inactive { session: SESSION, idle_since: at_ms(30_000) }]);
}

#[test]
fn a_datagram_given_an_older_instant_moves_no_deadline_back() {
    let (mut relay, a, _) = call();
    relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(10_000));
    relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(9_000));
    assert_eq!(relay.query(SESSION).unwrap().last_activity, at_ms(10_000));
    assert!(relay.poll_inactivity(at_ms(39_999)).is_empty());
    let notices = relay.poll_inactivity(at_ms(40_000));
    assert_eq!(notices, vec![Notice::Inactive { session: SESSION, idle_since: at_ms(10_000) }]);
}

#[test]
fn a_silent_session_raises_a_notice_each_inactivity_time_and_stays() {
    let (mut relay, a, _) = call();
    assert_eq!(relay.next_deadline(), Some(at_ms(30_000)));
    assert!(relay.poll_inactivity(at_ms(29_999)).is_empty());
    let notices = relay.poll_inactivity(at_ms(30_000));
    assert_eq!(notices, vec![Notice::Inactive { session: SESSION, idle_since: at_ms(0) }]);
    for t in [60_000, 90_000] {
        assert_eq!(relay.next_deadline(), Some(at_ms(t)));
        assert!(relay.poll_inactivity(at_ms(t - 1)).is_empty(), "none before {t} ms");
        let notices = relay.poll_inactivity(at_ms(t));
        assert_eq!(notices, vec![Notice::Inactive { session: SESSION, idle_since: at_ms(0) }]);
    }
    let report = relay.query(SESSION).unwrap();
    assert!(report.notified);
    let late = relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(91_000));
    assert!(matches!(late, Verdict::Forward { .. }), "a notified session still forwards");
}

#[test]
fn a_datagram_after_a_notice_starts_the_inactivity_time_anew() {
    let (mut relay, a, _) = call();
    assert_eq!(relay.poll_inactivity(at_ms(30_000)).len(), 1);
    relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(45_000));
    assert!(relay.poll_inactivity(at_ms(74_999)).is_empty());
    let notices = relay.poll_inactivity(at_ms(75_000));
    assert_eq!(notices, vec![Notice::Inactive { session: SESSION, idle_since: at_ms(45_000) }]);
}

#[test]
fn a_notice_raised_late_is_raised_once_and_the_next_an_inactivity_time_after() {
    let (mut relay, _, _) = call();
    assert_eq!(relay.poll_inactivity(at_ms(100_000)).len(), 1);
    assert_eq!(relay.next_deadline(), Some(at_ms(130_000)));
}

#[test]
fn a_datagram_moves_the_deadline() {
    let (mut relay, a, _) = call();
    relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(10_000));
    assert!(relay.poll_inactivity(at_ms(30_000)).is_empty());
    assert_eq!(relay.next_deadline(), Some(at_ms(40_000)));
    assert!(relay.poll_inactivity(at_ms(39_999)).is_empty());
    let notices = relay.poll_inactivity(at_ms(40_000));
    assert_eq!(notices, vec![Notice::Inactive { session: SESSION, idle_since: at_ms(10_000) }]);
}

#[test]
fn a_datagram_from_a_foreign_source_is_no_activity() {
    let (mut relay, a, _) = call();
    relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(5_000));
    relay.on_datagram(a.rtp, addr("203.0.113.66:4000"), RTP_LEN, at_ms(20_000));
    let notices = relay.poll_inactivity(at_ms(35_000));
    assert_eq!(notices, vec![Notice::Inactive { session: SESSION, idle_since: at_ms(5_000) }]);
}

#[test]
fn sessions_raise_their_notices_in_deadline_order() {
    let mut relay = relay(4);
    relay.allocate(SessionId(2), Side::A, at_ms(1_000)).unwrap();
    relay.allocate(SessionId(1), Side::A, at_ms(2_000)).unwrap();
    let both = relay.poll_inactivity(at_ms(32_000));
    assert_eq!(
        both,
        vec![
            Notice::Inactive { session: SessionId(2), idle_since: at_ms(1_000) },
            Notice::Inactive { session: SessionId(1), idle_since: at_ms(2_000) },
        ]
    );
    assert!(relay.poll_inactivity(at_ms(61_999)).is_empty());
}

#[test]
fn a_released_session_raises_no_notice() {
    let (mut relay, _, _) = call();
    relay.release(SESSION);
    assert_eq!(relay.next_deadline(), None);
    assert!(relay.poll_inactivity(at_ms(30_000)).is_empty());
}

/// Put off, a session raises nothing and is due at its true deadline; one
/// whose deadline is reached, and one not held, are not.
#[test]
fn a_session_due_is_put_off_while_its_activity_or_its_notice_is_recent() {
    let (mut relay, a, _) = call();
    relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(10_000));
    assert!(relay.media.put_off(SESSION, at_ms(30_000)));
    assert_eq!(relay.next_deadline(), Some(at_ms(40_000)));
    assert!(!relay.media.put_off(SESSION, at_ms(40_000)));
    assert_eq!(relay.poll_inactivity(at_ms(40_000)).len(), 1);
    assert!(relay.media.put_off(SESSION, at_ms(69_999)), "the last notice counts");
    assert_eq!(relay.next_deadline(), Some(at_ms(70_000)));
    assert!(!relay.media.put_off(SessionId(99), at_ms(70_000)));
}
