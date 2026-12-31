//! What closing a turn costs grows with the attempts and the legs the call
//! ended, not with their pairs.

use call::{Attempt, AttemptCause, AttemptOutcome, Deadline, LegState};
use insn_counter::least_of_three;

use super::*;
use crate::config::B2buaConfig;
use crate::initial_invite::build_initial_call;
use crate::test_call::{invite, src};

/// A call after `n` attempts of one leg each, every one failed.
fn failed_over(n: usize) -> Call {
    let turn = &mut sip_ids::TurnIds::fixed(1);
    let mut call = build_initial_call(&invite("closed"), src(), &B2buaConfig::default(), turn, 0);
    call.b_legs = (0..n)
        .map(|k| {
            let mut leg = call::testkit::dialled_leg(&format!("b-{k:06}"), "as");
            call::testkit::stage_leg(&mut leg, LegState::Terminated);
            leg
        })
        .collect();
    call.attempts = (0..n)
        .map(|k| Attempt {
            id: AttemptId(k),
            cause: AttemptCause::Failover,
            decision_ordinal: 1,
            legs: vec![format!("b-{k:06}")],
            no_answer: Deadline::Off,
            outcome: Some(AttemptOutcome::Failed),
        })
        .collect();
    call
}

/// Asserts that the events of a turn that starts from `start(n)` and leaves
/// `n` failed attempts, `expected(n)` of them, cost at most five times more
/// over 1600 than over 400.
fn assert_linear(start: impl Fn(&Call) -> TurnStart, expected: impl Fn(usize) -> usize) {
    let cost = |n: usize| {
        let call = failed_over(n);
        let opened = || (0..n).map(|k| (AttemptId(k), RouteAnswer::default())).collect();
        least_of_three(|| {
            let turn = events(&start(&call), &call, opened());
            assert_eq!(turn.len(), expected(n));
        })
        .expect("a user-space instruction counter")
    };
    let (few, many) = (cost(400), cost(1600));
    assert!(many <= 5 * few, "{few} instructions over 400 attempts, {many} over 1600");
}

#[test]
fn a_turn_is_closed_in_linear_time() {
    assert_linear(TurnStart::of, |_| 0);
}

/// Each attempt starts and ends, and each leg ends, in the turn.
#[test]
fn a_turn_of_many_events_is_closed_in_linear_time() {
    assert_linear(|_| TurnStart::unborn(), |n| 3 * n);
}
