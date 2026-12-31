//! Two copies of a call are met leg by leg in linear time.

use call::{Call, CallModelState, RelayOwner};
use insn_counter::least_of_three;

use super::super::diverged::{only_here_to_end, own_records, union_of};
use super::super::ending::own_open_rounds;
use super::super::meeting::takes_a_copys_dial;
use super::answered;
use crate::store::Enveloped;

/// A copy of a call that dialled `n` legs.
fn dialled(n: usize) -> Enveloped {
    let mut copy = answered(6, 1, CallModelState::Active);
    copy.call.b_legs = (0..n)
        .map(|k| call::testkit::dialled_leg(&format!("b-w0-another-boot-{k:06}"), "ourtag"))
        .collect();
    copy
}

/// Asserts that `op`, over two copies of a call of 1600 legs, retires at most
/// five times what it does over 400.
fn assert_linear(name: &str, op: impl Fn(&Enveloped, &Call)) {
    let cost = |n: usize| {
        let (ours, theirs) = (dialled(n), dialled(n).call);
        least_of_three(|| op(&ours, &theirs)).expect("a user-space instruction counter")
    };
    let (few, many) = (cost(400), cost(1600));
    assert!(many <= 5 * few, "{name}: {few} instructions over 400 legs, {many} over 1600");
}

#[test]
fn the_legs_of_two_copies_are_united_in_linear_time() {
    let by = RelayOwner::new("w0", "this worker");
    assert_linear("union_of", |ours, theirs| {
        let union = union_of(ours.clone(), theirs, theirs, &by);
        assert_eq!(union.call.b_legs.len(), theirs.b_legs.len());
    });
    assert_linear("own_records", |ours, theirs| {
        std::mem::forget(own_records(ours.call.clone(), theirs, &by));
    });
}

#[test]
fn the_legs_of_two_copies_are_met_in_linear_time() {
    let by = RelayOwner::new("w0", "this worker");
    assert_linear("only_here_to_end", |ours, theirs| {
        assert!(!only_here_to_end(&ours.call, theirs, &by));
    });
    assert_linear("own_open_rounds", |ours, theirs| {
        assert!(own_open_rounds(&ours.call, theirs, &by).1.is_empty());
    });
    assert_linear("takes_a_copys_dial", |ours, theirs| {
        assert!(!takes_a_copys_dial(&ours.call, theirs, &by));
    });
}
