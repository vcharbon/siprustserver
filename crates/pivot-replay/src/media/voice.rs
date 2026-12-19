//! What a shape-mode endpoint says in its talkspurts and where that audio
//! comes from: the one place a leg's payload is chosen, its source carried
//! on what the leg did ([`super::director::LegRun`]) to what the cell's
//! report says of its audio and to what the keeping of it allows.

use media_harness::{reference_clip, ClipName};
use serde::{Deserialize, Serialize};

use super::director::LegRun;

/// The clips the legs say, in the document's leg order, round.
const CLIPS: [ClipName; 3] = [ClipName::Alice, ClipName::Bob, ClipName::Charlie];

/// Where the audio an endpoint says comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Voice {
    /// A reference clip of the media harness, synthesised by the replay: no
    /// byte of a capture.
    Synthetic,
    /// A source no one stated; nothing of it is ever kept.
    Unstated,
}

impl Voice {
    /// The voice of a cell over its legs' `runs`: synthetic where each leg's
    /// is, unstated otherwise.
    pub fn of_cell(runs: &[LegRun]) -> Voice {
        runs.iter().fold(Voice::Synthetic, |cell, run| match (cell, run.voice) {
            (Voice::Synthetic, Voice::Synthetic) => Voice::Synthetic,
            (Voice::Unstated, _) | (_, Voice::Unstated) => Voice::Unstated,
        })
    }
}

/// What the leg at `at` in the document's order says, and its source.
pub fn of_leg(at: usize) -> (Vec<i16>, Voice) {
    let clip = CLIPS.get(at % CLIPS.len()).copied().unwrap_or(ClipName::Alice);
    (reference_clip(clip), Voice::Synthetic)
}
