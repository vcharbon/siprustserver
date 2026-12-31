//! Two copies of one call are met leg by leg: what that costs grows with the
//! legs the call dialled, never with their pairs.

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
