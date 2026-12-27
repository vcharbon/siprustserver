//! A few calls of each way a first destination fails, on a network that
//! loses nothing and with one message lost by name: every net passes them.

use callfuzz::Dim;
use callshapes::failover::{Before, Cell, Fails, Outcome};

use super::faults::Faults;
use super::shape::{Drawn, Family};
use super::{fuzz_one, lane_config};

/// The calls of each way to fail.
const CALLS: usize = 12;

/// Whether the second destination answers a caller who heard no provisional of
/// it, on whose one dialog the first described its media.
fn answers_unheard(cell: &Cell) -> bool {
    let described = matches!(cell.before, Before::EarlyMedia | Before::Reliable);
    described && cell.outcome == Outcome::AnswersUnrung
}

/// The first [`CALLS`] calls the lane draws whose first destination `fails`
/// so, `lost` percent of them losing one message by name, pass every net. The
/// calls [`answers_unheard`] names are the campaigns' alone.
fn calls_pass(fails: Fails, lost: u64) {
    let config = lane_config(1).with(Dim::LostMessage, lost);
    let seeds = (0..).map(|n| config.seed_of(&format!("switch-{n}")));
    let drawing = seeds.filter(|seed| match Family::Failover.draw(*seed) {
        Drawn::Failover(cell) => cell.fails == fails && !answers_unheard(&cell),
        Drawn::Cell(_) => false,
    });
    for seed in drawing.take(CALLS) {
        let judged = fuzz_one(Family::Failover, config, Faults::default(), 0, seed);
        let found = &judged.findings;
        assert!(found.is_empty(), "{seed:#018x} {}: {found:?}", judged.draw);
    }
}

#[test]
fn a_call_whose_first_destination_refuses_moves_on() {
    calls_pass(Fails::Refuses, 0);
}

#[test]
fn a_refusal_not_failed_over_on_ends_the_call() {
    calls_pass(Fails::Kept, 0);
}

#[test]
fn a_call_whose_first_destination_never_answers_moves_on() {
    calls_pass(Fails::NoAnswer, 0);
}

#[test]
fn a_call_whose_first_destination_is_dead_moves_on() {
    calls_pass(Fails::Dead, 0);
}

#[test]
fn a_call_that_moves_on_recovers_the_message_it_loses() {
    for fails in [Fails::Refuses, Fails::NoAnswer] {
        calls_pass(fails, 100);
    }
}
