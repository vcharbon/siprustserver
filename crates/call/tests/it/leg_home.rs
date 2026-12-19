//! A leg's home through the positional codec (ADR-0008): each leg's own
//! survives encode→decode, set or not, and a body written before the leg had
//! the slot decodes it as `None`.

use crate::common::representative_call;
use call::{CallBodyCodec, MsgpackCodec};

/// Each leg's home survives encode→decode, distinct per leg.
#[test]
fn each_legs_home_round_trips() {
    let codec = MsgpackCodec::new();
    let mut call = representative_call();
    call.a_leg.home = Some("north".into());
    call.b_legs[0].home = Some("south".into());

    let decoded = codec.decode(&codec.encode(&call).unwrap()).unwrap();
    assert_eq!(decoded.a_leg.home.as_deref(), Some("north"));
    assert_eq!(decoded.b_legs[0].home.as_deref(), Some("south"));
    assert_eq!(decoded, call, "full value preserved");
}

/// A leg with no home beside one with a home: its slot decodes as `None`,
/// the other leg's as written.
#[test]
fn a_leg_without_a_home_round_trips_to_none() {
    let codec = MsgpackCodec::new();
    let mut call = representative_call();
    call.b_legs[0].home = Some("south".into());
    call.a_leg.home = None;

    let decoded = codec.decode(&codec.encode(&call).unwrap()).unwrap();
    assert_eq!(decoded.a_leg.home, None);
    assert_eq!(decoded.b_legs[0].home.as_deref(), Some("south"));
    assert_eq!(decoded, call, "full value preserved");
}

/// `call`'s body as a build whose leg ends before its home writes it: every
/// leg an array one slot shorter, the home's trailing nil gone.
fn written_before_home(call: &call::Call) -> Vec<u8> {
    let mut body = rmp_serde::to_vec(call).expect("serializes");
    for leg in std::iter::once(&call.a_leg).chain(&call.b_legs) {
        assert_eq!(leg.home, None, "an older build writes no home");
        let with_slot = rmp_serde::to_vec(leg).expect("serializes");
        let [0xdc, hi, lo, ..] = with_slot[..] else { panic!("a leg is a 16-bit array") };
        assert_eq!(with_slot.last(), Some(&0xc0), "its last slot, the home, is nil");
        let [hi, lo] = (u16::from_be_bytes([hi, lo]) - 1).to_be_bytes();
        let mut without = vec![0xdc, hi, lo];
        without.extend_from_slice(&with_slot[3..with_slot.len() - 1]);
        let at = body
            .windows(with_slot.len())
            .position(|w| w == with_slot)
            .expect("the body holds the leg");
        body.splice(at..at + with_slot.len(), without);
    }
    body
}

/// A body written before the leg had a home decodes, each leg's home `None`
/// and every other field as written.
#[test]
fn a_body_written_before_the_home_decodes_each_leg_homeless() {
    let codec = MsgpackCodec::new();
    let call = representative_call();
    let current = codec.encode(&call).unwrap();
    let older = written_before_home(&call);
    assert_eq!(older.len(), current.len() - 1 - call.b_legs.len(), "one slot fewer per leg");

    let decoded = codec.decode(&older).expect("an older body decodes");
    assert_eq!(decoded.a_leg.home, None);
    assert!(decoded.b_legs.iter().all(|l| l.home.is_none()));
    assert_eq!(decoded, call, "every other field as written");
}
