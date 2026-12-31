//! Two copies of one call are met leg by leg, event by event and REFER by
//! REFER: what that costs grows with the legs the call dialled, the events it
//! recorded and the REFERs it sent, never with their pairs.

use call::helpers::{holds_records_of, keep_dialogs, merge_exempt, sent_past, settled_in};
use call::model::*;
use insn_counter::least_of_three;

use crate::model_helpers::settled_call;

/// A call that dialled `n` legs, no two of their ids apart before the last
/// bytes.
fn dialled(n: usize) -> Call {
    let mut call = settled_call();
    let leg = call.b_legs.first().expect("the callee's leg").clone();
    call.b_legs = (0..n)
        .map(|k| {
            let mut leg = leg.clone();
            leg.leg_id = format!("b-w0-another-boot-{k:06}");
            leg
        })
        .collect();
    call
}

/// Asserts that `op`, over two copies of a call of 1600 legs, retires at most
/// five times what it does over 400: linear, with a quarter of slack.
fn assert_linear(name: &str, op: impl Fn(&Call, &Call)) {
    let cost = |n: usize| {
        let (held, other) = (dialled(n), dialled(n));
        least_of_three(|| op(&held, &other)).expect("a user-space instruction counter")
    };
    let (few, many) = (cost(400), cost(1600));
    assert!(many <= 5 * few, "{name}: {few} instructions over 400 legs, {many} over 1600");
}

#[test]
fn the_legs_of_two_copies_are_compared_in_linear_time() {
    let by = RelayOwner::new("w0", "a-boot");
    assert_linear("holds_records_of", |held, other| {
        assert!(holds_records_of(Some(held), other, &by));
    });
    assert_linear("settled_in", |held, other| assert!(settled_in(other, held).is_empty()));
    assert_linear("sent_past", |held, other| assert!(!sent_past(held, other)));
}

#[test]
fn the_legs_of_two_copies_are_merged_in_linear_time() {
    assert_linear("merge_exempt", |held, other| {
        std::mem::forget(merge_exempt(held.clone(), other));
    });
    assert_linear("keep_dialogs", |held, other| {
        std::mem::forget(keep_dialogs(held.clone(), other));
    });
}

/// A call that recorded `n` provisionals of one leg, one a second.
fn recorded(n: i64) -> Call {
    let mut call = settled_call();
    call.cdr_events = (0..n)
        .map(|k| CdrEvent {
            event_type: CdrEventType::Provisional,
            timestamp: 1_000 * k,
            leg_id: "b-1".into(),
            status_code: Some(180),
            reason: None,
            decision_ordinal: 1,
        })
        .collect();
    call
}

#[test]
fn the_events_of_two_copies_are_merged_in_linear_time() {
    let cost = |n: i64| {
        let (held, other) = (recorded(n), recorded(n));
        least_of_three(|| {
            let merged = merge_exempt(held.clone(), &other);
            assert_eq!(merged.cdr_events, held.cdr_events, "each copy's events are the other's");
        })
        .expect("a user-space instruction counter")
    };
    let (few, many) = (cost(600), cost(2400));
    assert!(many <= 5 * few, "{few} instructions over 600 events, {many} over 2400");
}

/// A call whose callee was sent `n` REFERs in one dialog.
fn referred(n: i64) -> Call {
    let mut call = settled_call();
    let dialog = call.b_legs.iter_mut().flat_map(|leg| leg.dialogs.iter_mut()).next();
    dialog.expect("the callee's dialog").subscribed = (0..n)
        .map(|k| Subscribed { refer_cseq: 100 + k, origin_cseq: Some(k), ended: true })
        .collect();
    call
}

#[test]
fn the_refers_of_two_copies_are_merged_in_linear_time() {
    let cost = |n: i64| {
        let (held, other) = (referred(n), referred(n));
        least_of_three(|| {
            let merged = keep_dialogs(held.clone(), &other);
            assert_eq!(merged.b_legs, held.b_legs, "each copy's REFERs are the other's");
        })
        .expect("a user-space instruction counter")
    };
    let (few, many) = (cost(600), cost(2400));
    assert!(many <= 5 * few, "{few} instructions over 600 REFERs, {many} over 2400");
}
