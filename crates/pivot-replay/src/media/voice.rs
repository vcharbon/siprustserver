//! What a shape-mode endpoint says in its talkspurts and where that audio
//! comes from: the one place a leg's payload is chosen, its source carried
//! on what the leg did ([`super::director::LegRun`]) to what the cell's
//! report says of its audio and to what the keeping of it allows.

use media_harness::{reference_clip, ClipName};
use serde::{Deserialize, Serialize};

use super::director::LegRun;
use super::plan::{LegPlan, Played};
use super::script::script;
use media_harness::player::Verb;
use rtp_trace::PayloadHash;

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

/// What the leg at `at`, following `plan`, says in `played`. Where the
/// case authors the leg's plays, each says on from where those before it
/// stopped, and one beside them another voice, so that no two say the same
/// within the clip's length; else each says the clip from its start. A plan
/// with a seed says it in a voice of that seed's.
pub(super) fn says(at: usize, plan: &LegPlan, played: &Played) -> Vec<i16> {
    let (clip, _) = of_leg(at);
    let clip = plan.seed.map_or(clip.clone(), |seed| voice_of(seed, at, &clip));
    if plan.plays.iter().all(|p| p.stream.play.is_none()) {
        return clip;
    }
    let beside = plan.is_beside(played);
    let mut clip = if beside { beside_voice(&clip) } else { clip };
    let before = plan.plays.iter().take_while(|p| p.index != played.index);
    let said: usize = before
        .filter(|p| plan.is_beside(p) == beside)
        .flat_map(|p| script(&p.stream, p.ptime_ms, &clip).verbs().to_vec())
        .map(|verb| if let Verb::Say(samples) = verb { samples.len() } else { 0 })
        .sum();
    let from = said.checked_rem(clip.len()).unwrap_or(0);
    clip.rotate_left(from);
    clip
}

/// `clip` under a noise of its own to `seed` and the leg at `at`, a third as
/// loud at its peak: no frame of two seeds' voices is the other's copy.
fn voice_of(seed: u64, at: usize, clip: &[i16]) -> Vec<i16> {
    let peak = clip.iter().map(|sample| i64::from(sample.unsigned_abs())).max().unwrap_or(0);
    let mut state = PayloadHash::of(format!("{seed:#x}/{at}").as_bytes()).get();
    let mut noise = || {
        state =
            state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        let unit = i64::try_from(state >> 48).unwrap_or(0).saturating_sub(1 << 15);
        unit.saturating_mul(peak / 4) >> 15
    };
    let mixed = |sample: &i16| (i64::from(*sample) * 3 / 4).saturating_add(noise());
    clip.iter().map(mixed).map(|sample| i16::try_from(sample).unwrap_or_default()).collect()
}

/// The voice beside `clip`'s: the clip read 4 samples for 5, a higher
/// voice, over the clip's length.
fn beside_voice(clip: &[i16]) -> Vec<i16> {
    (0..clip.len())
        .filter_map(|n| clip.get((n * 5 / 4).checked_rem(clip.len())?).copied())
        .collect()
}

#[cfg(test)]
#[path = "voice_tests.rs"]
mod tests;
