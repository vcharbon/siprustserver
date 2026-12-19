//! Never-used pairs are handed out lowest first, then released pairs in the
//! order they were freed; a side keeps its pair and exhaustion is an answer.

use media_relay_core::{AllocateError, PortPair, Release, SessionId, Side};

use crate::support::{at_ms, relay};

#[test]
fn sides_take_the_lowest_free_pairs_in_order() {
    let mut relay = relay(4);
    assert_eq!(relay.next_pair(), Some(PortPair { rtp: 30000, rtcp: 30001 }));
    let a = relay.allocate(SessionId(1), Side::A, at_ms(0)).unwrap();
    let b = relay.allocate(SessionId(1), Side::B, at_ms(0)).unwrap();
    let c = relay.allocate(SessionId(2), Side::A, at_ms(0)).unwrap();
    assert_eq!(a, PortPair { rtp: 30000, rtcp: 30001 });
    assert_eq!(b, PortPair { rtp: 30002, rtcp: 30003 });
    assert_eq!(c, PortPair { rtp: 30004, rtcp: 30005 });
    assert_eq!(relay.next_pair(), Some(PortPair { rtp: 30006, rtcp: 30007 }));
}

#[test]
fn allocating_a_side_again_answers_its_pair_and_takes_none() {
    let mut relay = relay(4);
    let first = relay.allocate(SessionId(1), Side::A, at_ms(0)).unwrap();
    let again = relay.allocate(SessionId(1), Side::A, at_ms(5)).unwrap();
    assert_eq!(again, first);
    assert_eq!(relay.counters().free_pairs, 3);
    assert_eq!(relay.ports_of(SessionId(1), Side::A), Some(first));
    assert_eq!(relay.ports_of(SessionId(1), Side::B), None);
}

#[test]
fn a_full_range_answers_exhausted_and_holds_what_it_held() {
    let mut relay = relay(2);
    relay.allocate(SessionId(1), Side::A, at_ms(0)).unwrap();
    relay.allocate(SessionId(1), Side::B, at_ms(0)).unwrap();
    assert_eq!(relay.next_pair(), None);
    assert_eq!(relay.allocate(SessionId(2), Side::A, at_ms(0)), Err(AllocateError::Exhausted));
    assert_eq!(relay.counters().free_pairs, 0);
    assert_eq!(relay.counters().sessions, 1, "the refused allocation created no session");
    assert!(relay.query(SessionId(2)).is_none());
}

#[test]
fn a_released_pair_waits_behind_the_never_used_ones_and_those_freed_before_it() {
    let mut relay = relay(4);
    relay.allocate(SessionId(1), Side::A, at_ms(0)).unwrap();
    relay.allocate(SessionId(2), Side::A, at_ms(0)).unwrap();
    relay.allocate(SessionId(3), Side::A, at_ms(0)).unwrap();
    assert!(matches!(relay.release(SessionId(2)), Release::Released(_)));
    assert!(matches!(relay.release(SessionId(1)), Release::Released(_)));
    assert_eq!(relay.counters().free_pairs, 3);
    assert_eq!(relay.next_pair(), Some(PortPair { rtp: 30006, rtcp: 30007 }));
    let first = relay.allocate(SessionId(4), Side::A, at_ms(0)).unwrap();
    let second = relay.allocate(SessionId(4), Side::B, at_ms(0)).unwrap();
    let third = relay.allocate(SessionId(5), Side::A, at_ms(0)).unwrap();
    assert_eq!([first.rtp, second.rtp, third.rtp], [30006, 30002, 30000]);
}

#[test]
fn a_pair_set_aside_goes_behind_every_free_pair() {
    let mut relay = relay(3);
    assert_eq!(relay.set_aside_next(), Some(PortPair { rtp: 30000, rtcp: 30001 }));
    assert_eq!(relay.next_pair(), Some(PortPair { rtp: 30002, rtcp: 30003 }));
    assert_eq!(relay.counters().free_pairs, 3, "a pair set aside stays free");
    let first = relay.allocate(SessionId(1), Side::A, at_ms(0)).unwrap();
    let second = relay.allocate(SessionId(1), Side::B, at_ms(0)).unwrap();
    let third = relay.allocate(SessionId(2), Side::A, at_ms(0)).unwrap();
    assert_eq!([first.rtp, second.rtp, third.rtp], [30002, 30004, 30000]);
    assert_eq!(relay.set_aside_next(), None, "a full range has no pair to set aside");
    assert_eq!(relay.counters().free_pairs, 0);
}
