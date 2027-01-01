//! The no-panic property lane of the NG reply readers and of the callback
//! reader (ADR-0051 §8): whatever bytes a relay's datagram carries, the
//! frame, the bencode decoder and every typed reply return a value or a
//! typed error, never a panic; whatever body a callback carries, its reader
//! returns the session the body frames or a typed error ([`callback`]).
//!
//! A case ([`case`]) reads the datagram as the port reads a reply: the
//! frame, then each typed reply of its body (the outcome, the relay port its
//! description states, the names of a `list`, the statistics of a `query`
//! or a `delete`), and the bytes from the first `d` on decoded alone, so a
//! mutation reaches the decoder whether or not the cookie still frames.
//!
//! Four slow-lane tests (`just test-slow` runs them in the test profile, so
//! overflow checks and debug assertions are on), on threads with the lane's
//! small stack:
//!
//! - [`structured_corpus_never_panics`]: every deterministic structured
//!   mutation of every seed ([`wire_mutations::binary::families`]);
//! - [`random_mutations_never_panic`]: proptest over stacked random
//!   mutations, a fixed case count, failures persisted under
//!   `proptest-regressions/` beside this file;
//! - [`callback_structured_corpus_never_panics`] and
//!   [`callback_random_mutations_never_panic`]: the same over the callback
//!   seeds, each session read framed again as the body it was read from.

use std::fmt::Write as _;
use std::panic::{catch_unwind, AssertUnwindSafe};

use proptest::collection::vec;
use wire_mutations::binary::{self, Mutation};
use wire_mutations::lane::{on_lane_stack, runner, LANE_STACK};

mod callback;
mod case;
mod seeds;

use case::case;
use seeds::Value;

/// Cases of the proptest property.
const CASES: u32 = 4096;

/// Threads the corpus is spread over, each on the lane's stack.
const WORKERS: usize = 4;

/// Every seed, unmutated, reads as the reply it was written as, and cut by
/// its last byte reads as no frame: the lane drives the readers' paths to a
/// value, not only their refusals.
#[test]
fn every_seed_reads_as_the_reply_it_was_written_as() {
    on_lane_stack(|| {
        for seed in seeds::all() {
            let read = case(&seed.wire);
            assert!(read.cookie.is_ok(), "{}: {:?}", seed.name, read.cookie);
            assert_eq!(read.bare, Ok(()), "{}", seed.name);
            let statistics = matches!(seed.value, Value::Statistics(_));
            assert_eq!(read.passed, Ok(statistics), "{}", seed.name);
            let body = read.body.unwrap_or_else(|| panic!("{}: no frame", seed.name));
            assert_eq!(body.outcome, Ok(seed.said.clone()), "{}", seed.name);
            match &seed.value {
                Value::Port(port) => {
                    assert_eq!(body.port, Ok(*port), "{}", seed.name);
                    let described = body.described.map(|described| described.port);
                    assert_eq!(described, Ok(*port), "{}", seed.name);
                }
                Value::Names(names) => assert_eq!(&body.names, &Ok(names.clone()), "{}", seed.name),
                Value::Statistics(statistics) => {
                    assert!(body.has_statistics, "{}", seed.name);
                    assert_eq!(body.statistics, Ok(*statistics), "{}", seed.name);
                }
                Value::Nothing => {
                    assert!(body.port.is_err() && body.names.is_err(), "{}", seed.name);
                    assert!(!body.has_statistics, "{}", seed.name);
                }
            }
            let cut = case(seed.wire.get(..seed.wire.len() - 1).unwrap_or_default());
            assert_eq!(cut.body, None, "{}: a cut reply is no frame", seed.name);
        }
    });
}

/// Every structured mutation of every seed returns a value or an error.
#[test]
#[ignore = "slow lane: no-panic property lane"]
fn structured_corpus_never_panics() {
    let seeds = seeds::all();
    let jobs: Vec<(usize, &'static str, Mutation)> = seeds
        .iter()
        .enumerate()
        .flat_map(|(i, s)| {
            binary::families(&s.wire)
                .into_iter()
                .flat_map(move |(family, ms)| ms.into_iter().map(move |m| (i, family, m)))
        })
        .collect();
    let (seeds, jobs) = (&seeds, &jobs);
    let failed: Vec<String> = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..WORKERS)
            .map(|w| {
                std::thread::Builder::new()
                    .name(format!("no-panic-lane-{w}"))
                    .stack_size(LANE_STACK)
                    .spawn_scoped(scope, move || {
                        let mut failed = Vec::new();
                        for (i, family, m) in jobs.iter().skip(w).step_by(WORKERS) {
                            let seed = &seeds[*i];
                            let input = binary::apply(&seed.wire, m);
                            if catch_unwind(AssertUnwindSafe(|| case(&input))).is_err() {
                                failed.push(format!("{} {family} {m:?}", seed.name));
                            }
                        }
                        failed
                    })
                    .expect("spawn a lane worker")
            })
            .collect();
        workers.into_iter().flat_map(|w| w.join().expect("lane worker")).collect()
    });
    let mut report = String::new();
    for line in &failed {
        let _ = writeln!(report, "{line}");
    }
    assert!(report.is_empty(), "a reader panicked:\n{report}");
}

/// Every callback seed reads as the session it names, and cut by its last
/// byte reads as no callback.
#[test]
fn every_callback_seed_reads_as_the_session_it_names() {
    on_lane_stack(|| {
        for seed in callback::seeds() {
            assert_eq!(callback::case(&seed.body).as_deref(), Ok(seed.session), "{}", seed.name);
            let cut = seed.body.get(..seed.body.len() - 1).unwrap_or_default();
            assert!(callback::case(cut).is_err(), "{}: a cut body names no session", seed.name);
        }
    });
}

/// Every structured mutation of every callback seed returns a session or
/// an error, and a session read is framed again as the body.
#[test]
#[ignore = "slow lane: no-panic property lane"]
fn callback_structured_corpus_never_panics() {
    on_lane_stack(|| {
        let mut failed = String::new();
        for seed in callback::seeds() {
            for (family, mutations) in binary::families(&seed.body) {
                for m in mutations {
                    let input = binary::apply(&seed.body, &m);
                    let read = catch_unwind(AssertUnwindSafe(|| callback::framed_again(&input)));
                    if !matches!(read, Ok(true)) {
                        let _ = writeln!(failed, "{} {family} {m:?}", seed.name);
                    }
                }
            }
        }
        assert!(failed.is_empty(), "a callback read panicked or misread:\n{failed}");
    });
}

/// Up to four stacked mutations of any callback seed return a session or
/// an error, and a session read is framed again as the body.
#[test]
#[ignore = "slow lane: no-panic property lane"]
fn callback_random_mutations_never_panic() {
    on_lane_stack(|| {
        let seeds = callback::seeds();
        let strategy = (0..seeds.len(), vec(binary::mutation(), 1..=4));
        let mut runner = runner("tests/it/no_panic_lane/proptest-regressions/callbacks.txt", CASES);
        let result = runner.run(&strategy, |(i, mutations)| {
            let input =
                mutations.iter().fold(seeds[i].body.clone(), |acc, m| binary::apply(&acc, m));
            proptest::prop_assert!(callback::framed_again(&input));
            Ok(())
        });
        if let Err(e) = result {
            panic!("{e}");
        }
    });
}

/// Up to four stacked mutations of any seed return a value or an error.
#[test]
#[ignore = "slow lane: no-panic property lane"]
fn random_mutations_never_panic() {
    on_lane_stack(|| {
        let seeds = seeds::all();
        let strategy = (0..seeds.len(), vec(binary::mutation(), 1..=4));
        let mut runner = runner("tests/it/no_panic_lane/proptest-regressions/replies.txt", CASES);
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
