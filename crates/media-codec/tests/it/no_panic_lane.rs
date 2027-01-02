//! The no-panic property lane of the coders (ADR-0051 §8): whatever a stream
//! holds, in whatever order, each call answers within its bounds ([`case`]).

use proptest::collection::vec;
use proptest::prelude::*;
use wire_mutations::lane::{on_lane_stack, runner};

pub mod case;
pub mod seeds;

const CASES: u32 = 4096;

#[test]
fn a_whole_stream_reaches_every_call_of_each_codec() {
    for (codec, seed) in seeds::streams().into_iter().enumerate() {
        let case::Tally { decoded, concealed, encoded, noise } = case::case(&seed);
        assert!([decoded, concealed, encoded].iter().all(|n| *n > 2), "{codec}: {decoded}");
        assert!(noise > 0 || codec < case::BUILT_IN, "{codec}: {noise}");
    }
}

#[test]
#[ignore = "slow lane: no-panic property lane"]
fn random_streams_never_panic() {
    on_lane_stack(|| {
        let mut runner = runner("tests/it/no_panic_lane/proptest-regressions/coders.txt", CASES);
        let result = runner.run(&vec(any::<u8>(), 0..3_000), |input| {
            case::case(&input);
            Ok(())
        });
        if let Err(e) = result {
            panic!("{e}");
        }
    });
}
