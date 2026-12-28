//! What the draws of the calls that move to a second destination meet, and a
//! few calls of each way a first destination fails, on a network that loses
//! nothing and with one message lost by name: every net passes them.

use std::collections::HashSet;

use callfuzz::Dim;
use callshapes::failover::{Fails, Outcome, OUTCOMES};
use callshapes::setup::Mode;

use super::faults::Faults;
use super::shape::{Drawn, Family};
use super::{fuzz_one, lane_config};

/// The calls of each way to fail.
const CALLS: usize = 12;

/// The first [`CALLS`] calls the lane draws whose first destination `fails`
/// so, `lost` percent of them losing one message by name, pass every net.
fn calls_pass(fails: Fails, lost: u64) {
    let config = lane_config(1).with(Dim::LostMessage, lost);
    let seeds = (0..).map(|n| config.seed_of(&format!("switch-{n}")));
    let drawing = seeds.filter(|seed| match Family::Failover.draw(*seed) {
        Drawn::Failover(cell, _) => cell.fails == fails,
        Drawn::Cell(_) => false,
    });
    for seed in drawing.take(CALLS) {
        let judged = fuzz_one(Family::Failover, config, Faults::default(), 0, seed);
        let found = &judged.findings;
        assert!(found.is_empty(), "{seed:#018x} {}: {found:?}", judged.draw);
    }
}

/// The lane's first 2,000 seeds meet every way a second destination ends the
/// call in every mode, and one that never answers given up by either side.
#[test]
fn the_draws_meet_every_mode_with_every_ending() {
    let (mut endings, mut given_up) = (HashSet::new(), HashSet::new());
    let config = lane_config(1);
    for n in 0..2_000 {
        let Drawn::Failover(cell, side) =
            Family::Failover.draw(config.seed_of(&format!("switch-{n}")))
        else {
            continue;
        };
        if cell.fails == Fails::Kept {
            continue;
        }
        let (mode, by_system) = side.of(&cell).met();
        endings.insert((mode, cell.outcome));
        if cell.outcome == Outcome::Silent {
            given_up.insert((mode, by_system));
        }
    }
    for mode in [Mode::Transparent, Mode::Unreliable, Mode::PrackedHere] {
        for outcome in OUTCOMES {
            assert!(endings.contains(&(mode, outcome)), "{mode} never met {outcome:?}");
        }
        for by_system in [false, true] {
            assert!(given_up.contains(&(mode, by_system)), "{mode} given up by {by_system}");
        }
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
