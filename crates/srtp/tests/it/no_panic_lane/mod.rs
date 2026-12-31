//! The no-panic property lane (ADR-0051 §8): whatever a peer sends to a
//! protected port or states as key parameters, the contexts and the reader
//! answer a value or a refusal, and hold what [`case`] checks.
//!
//! - [`every_seed_reaches_its_values`] (default lane): each seed, unmutated;
//! - [`structured_corpus_never_panics`] (slow lane): every deterministic
//!   structured mutation of every seed ([`wire_mutations::binary::families`]);
//! - [`random_mutations_never_panic`] (slow lane): proptest over stacked
//!   random mutations, failures persisted under `proptest-regressions/`
//!   beside this file.

use std::panic::{catch_unwind, AssertUnwindSafe};

use proptest::collection::vec;
use wire_mutations::binary;
use wire_mutations::lane::{on_lane_stack, runner};

mod case;
mod seeds;

/// Cases of the proptest property.
const CASES: u32 = 4096;

/// What drives one reader of the lane.
type Drive = fn(&[u8]);

/// The two readers of the lane, and the seeds of each.
fn drivers() -> [(Drive, Vec<Vec<u8>>); 2] {
    let sessions = seeds::sessions().into_iter().map(|seed| seed.input).collect();
    let params = seeds::key_params().into_iter().map(|(text, _)| text.into()).collect();
    let packets: Drive = |input| {
        case::packets(input);
    };
    let key_params: Drive = |input| {
        case::key_params(input);
    };
    [(packets, sessions), (key_params, params)]
}

/// Each seed reaches a value of what it drives, not only its refusals.
#[test]
fn every_seed_reaches_its_values() {
    on_lane_stack(|| {
        for seed in seeds::sessions() {
            let seen = case::packets(&seed.input);
            assert_eq!((seen.rtp, seen.rtcp), (seed.rtp, seed.rtcp), "{}", seed.name);
        }
        for (text, suites) in seeds::key_params() {
            let read = case::key_params(text.as_bytes());
            let read: Vec<usize> = (0..read.len()).filter(|i| read[*i].is_ok()).collect();
            assert_eq!(read, suites, "{text}");
        }
    });
}

/// Every structured mutation of every seed is answered without a panic.
#[test]
#[ignore = "slow lane: no-panic property lane"]
fn structured_corpus_never_panics() {
    on_lane_stack(|| {
        let mut failed = Vec::new();
        for (drive, seeds) in drivers() {
            for seed in seeds {
                for (family, mutations) in binary::families(&seed) {
                    for m in mutations {
                        let input = binary::apply(&seed, &m);
                        if catch_unwind(AssertUnwindSafe(|| drive(&input))).is_err() {
                            failed.push(format!("{family} {m:?}"));
                        }
                    }
                }
            }
        }
        assert!(failed.is_empty(), "a case panicked:\n{}", failed.join("\n"));
    });
}

/// Up to four stacked mutations of any seed are answered without a panic.
#[test]
#[ignore = "slow lane: no-panic property lane"]
fn random_mutations_never_panic() {
    on_lane_stack(|| {
        for ((drive, seeds), name) in drivers().into_iter().zip(["packets", "key-params"]) {
            let strategy = (0..seeds.len(), vec(binary::mutation(), 1..=4));
            let file = format!("tests/it/no_panic_lane/proptest-regressions/{name}.txt");
            let mut runner = runner(Box::leak(file.into_boxed_str()), CASES);
            let result = runner.run(&strategy, |(i, mutations)| {
                let input =
                    mutations.iter().fold(seeds[i].clone(), |acc, m| binary::apply(&acc, m));
                drive(&input);
                Ok(())
            });
            if let Err(e) = result {
                panic!("{e}");
            }
        }
    });
}
