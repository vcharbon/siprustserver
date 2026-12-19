//! The serial types against a wide-integer model (RFC 1982 §3): two
//! positions on an unbounded line, reduced to 16 or 32 bits, are as far
//! apart and in the same order as on the line, wherever the wrap falls
//! between them.

use proptest::prelude::*;
use rtp_wire::{Seq, Timestamp};

fn seq_at(position: i64) -> Seq {
    Seq::new(position.rem_euclid(1 << 16) as u16)
}

fn timestamp_at(position: i64) -> Timestamp {
    Timestamp::new(position.rem_euclid(1 << 32) as u32)
}

proptest! {
    #[test]
    fn seq_distance_and_order_follow_the_line(
        a in -(1i64 << 40)..(1i64 << 40),
        d in -32767i64..=32767,
    ) {
        let (x, y) = (seq_at(a), seq_at(a + d));
        prop_assert_eq!(i64::from(x.distance(y)), d);
        prop_assert_eq!(i64::from(y.distance(x)), -d);
        prop_assert_eq!(y.is_after(x), d > 0);
        prop_assert_eq!(x.is_after(y), d < 0);
    }

    #[test]
    fn seq_advanced_by_moves_along_the_line(a in -(1i64 << 40)..(1i64 << 40), k in any::<u16>()) {
        prop_assert_eq!(seq_at(a).advanced_by(k), seq_at(a + i64::from(k)));
    }

    #[test]
    fn timestamp_distance_and_order_follow_the_line(
        a in -(1i64 << 50)..(1i64 << 50),
        d in -(i64::from(i32::MAX))..=i64::from(i32::MAX),
    ) {
        let (x, y) = (timestamp_at(a), timestamp_at(a + d));
        prop_assert_eq!(i64::from(x.distance(y)), d);
        prop_assert_eq!(i64::from(y.distance(x)), -d);
        prop_assert_eq!(y.is_after(x), d > 0);
        prop_assert_eq!(x.is_after(y), d < 0);
    }

    #[test]
    fn timestamp_advanced_by_moves_along_the_line(a in -(1i64 << 50)..(1i64 << 50), k in any::<u32>()) {
        prop_assert_eq!(timestamp_at(a).advanced_by(k), timestamp_at(a + i64::from(k)));
    }

    /// RFC 1982 §3.2: a pair half the space apart is undefined; neither is
    /// after the other.
    #[test]
    fn half_the_space_apart_neither_is_after(a in any::<i64>()) {
        let a = a >> 2;
        let (x, y) = (seq_at(a), seq_at(a + 32768));
        prop_assert_eq!((x.distance(y), y.distance(x)), (i16::MIN, i16::MIN));
        prop_assert!(!x.is_after(y) && !y.is_after(x));
        let (x, y) = (timestamp_at(a), timestamp_at(a + (1 << 31)));
        prop_assert_eq!((x.distance(y), y.distance(x)), (i32::MIN, i32::MIN));
        prop_assert!(!x.is_after(y) && !y.is_after(x));
    }
}

/// RFC 3550 §5.1: past the wrap, the smaller wire value is the later one.
#[test]
fn the_number_after_65535_is_0() {
    let last = Seq::new(65535);
    assert_eq!(last.advanced_by(1), Seq::new(0));
    assert!(Seq::new(0).is_after(last));
    assert_eq!(last.distance(Seq::new(2)), 3);
    assert!(Timestamp::new(5).is_after(Timestamp::new(u32::MAX - 5)));
    assert_eq!(Timestamp::new(u32::MAX).distance(Timestamp::new(159)), 160);
}

/// A number is not after itself.
#[test]
fn a_number_is_not_after_itself() {
    assert!(!Seq::new(7).is_after(Seq::new(7)));
    assert_eq!(Seq::new(7).distance(Seq::new(7)), 0);
    assert!(!Timestamp::new(7).is_after(Timestamp::new(7)));
}
