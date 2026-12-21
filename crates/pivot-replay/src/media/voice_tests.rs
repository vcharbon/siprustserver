use super::*;

use std::time::Duration;

use media_harness::audio::{heard_frames, HeardAudio, SentFrame};

/// The frames sought of a voice, from its [`FIRST`]th: past its onset.
const FIRST: usize = 20;
const SOUGHT: usize = 10;

/// The frames of `clip` sought, 20 ms each, at their place in it.
fn frames(clip: &[i16]) -> Vec<SentFrame> {
    clip.chunks(160)
        .zip(0u64..)
        .skip(FIRST)
        .take(SOUGHT)
        .map(|(samples, n)| SentFrame {
            at: Duration::from_millis(n * 20),
            samples: samples.to_vec(),
        })
        .collect()
}

/// How many of `said`'s frames play in `heard`.
fn found(said: &[i16], heard: &[i16]) -> usize {
    let heard = HeardAudio { from: Duration::ZERO, samples: heard };
    heard_frames(&frames(said), heard).iter().flatten().count()
}

/// Two streams of a cell at once are told apart: no voice, beside another's
/// or its own leg's, is taken for another.
#[test]
fn no_voice_of_a_cell_is_heard_in_another() {
    let voices: Vec<Vec<i16>> = (0..CLIPS.len())
        .flat_map(|at| {
            let (clip, _) = of_leg(at);
            [beside_voice(&clip), clip]
        })
        .collect();
    for (a, said) in voices.iter().enumerate() {
        assert_eq!(found(said, said), SOUGHT, "voice {a} is heard in itself");
        for (b, heard) in voices.iter().enumerate().filter(|(b, _)| *b != a) {
            let wrong = found(said, heard);
            assert_eq!(wrong, 0, "frames of voice {a} heard in voice {b}");
        }
    }
}
