//! The no-panic property lane of the RTP and RTCP readers (ADR-0051 §8):
//! whatever bytes a peer sends to a media port, the classifier, the RTP
//! reader, the event reader, the RTCP walk and every view answer a value or
//! an error, never a panic ([`case::case`]).
//!
//! - [`every_seed_reads_to_its_fields`] (default lane): each seed,
//!   unmutated;
//! - [`structured_corpus_never_panics`] (slow lane): every deterministic
//!   structured mutation of every seed ([`wire_mutations::binary::families`]);
//! - [`random_mutations_never_panic`] (slow lane): proptest over stacked
//!   random mutations, failures persisted under `proptest-regressions/`
//!   beside this file.

use std::panic::{catch_unwind, AssertUnwindSafe};

use proptest::collection::vec;
use rtp_wire::Demux;
use wire_mutations::binary;
use wire_mutations::lane::{on_lane_stack, runner};

mod case;
mod seeds;

use case::case;

/// Cases of the proptest property.
const CASES: u32 = 4096;

/// Each seed reads to the fields it was written with: the lane drives each
/// reader's path to a value, not only its refusals.
#[test]
fn every_seed_reads_to_its_fields() {
    on_lane_stack(|| {
        for seed in seeds::all() {
            let seen = case(&seed.wire);
            assert_eq!(seen.demux, seed.demux, "{}", seed.name);
            if seed.demux == Demux::Rtp {
                assert_eq!((seen.rtp, seen.events), (seed.rtp, seed.events), "{}", seed.name);
            } else {
                let rtcp = (seen.rtcp_packets, seen.rtcp_views, seen.rtcp_entries);
                assert_eq!(Some(rtcp), seed.rtcp, "{}", seed.name);
            }
        }
    });
}

/// Every structured mutation of every seed is read without a panic.
#[test]
#[ignore = "slow lane: no-panic property lane"]
fn structured_corpus_never_panics() {
    on_lane_stack(|| {
        let mut failed = Vec::new();
        for seed in seeds::all() {
            for (family, mutations) in binary::families(&seed.wire) {
                for m in mutations {
                    let input = binary::apply(&seed.wire, &m);
                    if catch_unwind(AssertUnwindSafe(|| case(&input))).is_err() {
                        failed.push(format!("{} {family} {m:?}", seed.name));
                    }
                }
            }
        }
        assert!(failed.is_empty(), "a reader panicked:\n{}", failed.join("\n"));
    });
}

/// Up to four stacked mutations of any seed are read without a panic.
#[test]
#[ignore = "slow lane: no-panic property lane"]
fn random_mutations_never_panic() {
    on_lane_stack(|| {
        let seeds = seeds::all();
        let strategy = (0..seeds.len(), vec(binary::mutation(), 1..=4));
        let mut runner = runner("tests/it/no_panic_lane/proptest-regressions/readers.txt", CASES);
        let result = runner.run(&strategy, |(i, mutations)| {
            let input =
                mutations.iter().fold(seeds[i].wire.clone(), |acc, m| binary::apply(&acc, m));
            case(&input);
            Ok(())
        });
        if let Err(e) = result {
            panic!("{e}");
        }
    });
}
