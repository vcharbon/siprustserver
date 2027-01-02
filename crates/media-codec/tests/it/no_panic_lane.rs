//! The no-panic property lane of the coders (ADR-0051 §8): whatever a stream
//! holds, in whatever order, each call answers within its bounds.

use media_codec::{Codec, Params, Rate, G722, PCMA, PCMU};
use proptest::collection::vec;
use proptest::prelude::*;
use wire_mutations::lane::{on_lane_stack, runner};

const CASES: u32 = 4096;

const CODECS: [(&dyn Codec, Rate); 3] =
    [(&PCMA, Rate::Hz8000), (&PCMU, Rate::Hz8000), (&G722, Rate::Hz16000)];

/// What comes of one packet's place in a stream, and the room given for it.
#[derive(Debug, Clone)]
enum Step {
    Payload(Vec<u8>, usize),
    Hole(usize, usize),
    Pcm(Vec<i16>, usize),
    Reset,
}

fn step() -> impl Strategy<Value = Step> {
    let extreme = prop_oneof![any::<i16>(), Just(i16::MIN), Just(i16::MAX)];
    prop_oneof![
        4 => (vec(any::<u8>(), 0..400), 0usize..900).prop_map(|(p, room)| Step::Payload(p, room)),
        3 => (prop_oneof![0usize..1_500, Just(usize::MAX)], 0usize..1_500)
            .prop_map(|(samples, room)| Step::Hole(samples, room)),
        2 => (vec(extreme, 0..400), 0usize..400).prop_map(|(pcm, room)| Step::Pcm(pcm, room)),
        1 => Just(Step::Reset),
    ]
}

fn case(codec: &dyn Codec, rate: Rate, steps: &[Step]) {
    let mut decoder = codec.decoder(&Params::default(), rate).unwrap();
    let mut encoder = codec.encoder(&Params::default(), rate).unwrap();
    for step in steps {
        match step {
            Step::Payload(payload, room) => {
                let mut out = vec![0; *room];
                if let Ok(written) = decoder.decode(payload, &mut out) {
                    assert_eq!(decoder.inspect(payload).map(|s| s.samples), Ok(written));
                }
            }
            Step::Hole(samples, room) => {
                let mut out = vec![0; *room];
                let written = decoder.lost(*samples, None, &mut out);
                assert!(written <= *samples.min(room) && written <= 60 * rate.per_ms());
            }
            Step::Pcm(pcm, room) => {
                let mut out = vec![0; *room];
                if let Ok(written) = encoder.encode(pcm, &mut out) {
                    assert_eq!(written * encoder.frame(), pcm.len());
                }
            }
            Step::Reset => {
                decoder.reset();
                encoder.reset();
            }
        }
    }
}

#[test]
#[ignore = "slow lane: no-panic property lane"]
fn random_streams_never_panic() {
    on_lane_stack(|| {
        let mut runner = runner("tests/it/no_panic_lane/proptest-regressions/coders.txt", CASES);
        let result = runner.run(&vec(step(), 1..24), |steps| {
            for (codec, rate) in CODECS {
                case(codec, rate, &steps);
            }
            Ok(())
        });
        if let Err(e) = result {
            panic!("{e}");
        }
    });
}
