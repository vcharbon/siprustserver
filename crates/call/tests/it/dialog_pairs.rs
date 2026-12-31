//! Two copies of one call are met dialog by dialog: what that costs grows with
//! the dialogs of a leg, never with their pairs.

use call::helpers::{
    holds_records_of, keep_dialogs, merge_exempt, raise_sequences, sent_past, settled_in,
};
use call::model::*;
use insn_counter::least_of_three;

use crate::model_helpers::settled_call;

/// A call whose callee leg holds `n` dialogs, tagged from `first`, no two of
/// their tags apart before the last bytes.
fn forked(n: usize, first: usize) -> Call {
    let mut call = settled_call();
    let leg = call.b_legs.first_mut().expect("the callee's leg");
    leg.dialogs = (first..first + n)
        .map(|k| {
            let tag = format!("{}{k:06}", "f".repeat(32));
            let mut dialog = Dialog::new("our-tag", &*tag, DialogState::Early, 1);
            let relay =
                RequestRecord { relayed_by: worker(), ..RequestRecord::relayed("INFO", 1, 1) };
            dialog.requests.push(relay);
            dialog
        })
        .collect();
    call
}

fn worker() -> RelayOwner {
    RelayOwner::new("w0", "a-boot")
}

/// Asserts that `op`, over two copies of a call of 400 dialogs, retires at most
/// five times what it does over 100: linear in the dialogs, with a quarter of
/// slack.
fn assert_linear(name: &str, op: impl Fn(&Call, &Call)) {
    assert_linear_from(0, name, op);
}

/// [`assert_linear`], the other copy's dialogs tagged from `first`.
fn assert_linear_from(first: usize, name: &str, op: impl Fn(&Call, &Call)) {
    let cost = |n: usize| {
        let (held, other) = (forked(n, 0), forked(n, first));
        least_of_three(|| op(&held, &other)).expect("a user-space instruction counter")
    };
    let (few, many) = (cost(100), cost(400));
    assert!(many <= 5 * few, "{name}: {few} instructions over 100 dialogs, {many} over 400");
}

fn drop_late<T>(value: T) {
    std::mem::forget(value);
}

#[test]
fn the_records_of_two_copies_are_met_in_linear_time() {
    assert_linear("holds_records_of", |held, other| {
        assert!(holds_records_of(Some(held), other, &worker()));
    });
    assert_linear("settled_in", |held, other| assert!(settled_in(other, held).is_empty()));
}

#[test]
fn the_sequences_of_two_copies_are_met_in_linear_time() {
    assert_linear("sent_past", |held, other| assert!(!sent_past(held, other)));
    assert_linear("raise_sequences", |held, other| drop_late(raise_sequences(held.clone(), other)));
    assert_linear("merge_exempt", |held, other| drop_late(merge_exempt(held.clone(), other)));
}

#[test]
fn the_dialogs_of_two_copies_are_united_in_linear_time() {
    assert_linear("keep_dialogs", |held, other| drop_late(keep_dialogs(held.clone(), other)));
    assert_linear_from(1000, "keep_dialogs, none in common", |held, other| {
        let kept = keep_dialogs(held.clone(), other);
        assert_eq!(kept.b_legs[0].dialogs.len(), 2 * other.b_legs[0].dialogs.len());
        drop_late(kept);
    });
}
