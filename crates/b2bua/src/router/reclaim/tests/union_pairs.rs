//! The union of two diverged copies meets their dialogs in linear time.

use call::{Call, CallModelState, Dialog, DialogState, RelayOwner};
use insn_counter::least_of_three;

use super::super::diverged::{own_records, union_leg};
use super::answered;

/// A call whose caller holds `n` early dialogs.
fn forked(n: usize) -> Call {
    let mut call = answered(6, 1, CallModelState::Active).call;
    call.a_leg.dialogs = (0..n)
        .map(|k| {
            let tag = format!("{}{k:06}", "f".repeat(32));
            Dialog::new(tag.as_str(), "alicetag", DialogState::Early, 1)
        })
        .collect();
    call
}

/// Asserts that `op`, over two copies of a call of 400 dialogs, retires at most
/// five times what it does over 100.
fn assert_linear(name: &str, op: impl Fn(Call, &Call) -> Call) {
    let cost = |n: usize| {
        let (ours, theirs) = (forked(n), forked(n));
        least_of_three(|| {
            let union = op(ours.clone(), &theirs);
            assert_eq!(union.a_leg.dialogs.len(), n);
        })
        .expect("a user-space instruction counter")
    };
    let (few, many) = (cost(100), cost(400));
    assert!(many <= 5 * few, "{name}: {few} instructions over 100 dialogs, {many} over 400");
}

#[test]
fn a_union_meets_the_dialogs_of_two_copies_in_linear_time() {
    assert_linear("union_leg", |mut ours, theirs| {
        union_leg(&mut ours.a_leg, &theirs.a_leg);
        ours
    });
    let by = RelayOwner::new("w0", "this worker");
    assert_linear("own_records", |ours, theirs| own_records(ours, theirs, &by));
}
