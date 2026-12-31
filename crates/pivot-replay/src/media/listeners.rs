//! The audio of each listener of a shape-mode cell over its whole call: one
//! WAV file per leg beside the files per stream ([`super::keep`]),
//! `heard-by-<leg>.wav` under the bundle's [`DIR`], of all that the leg's
//! endpoint took ([`super::received`]), whoever sent it.
//!
//! Its first sample stands at the start of the run, the zero of the
//! recording's `at_us`, so that second 2 of the file is second 2 of the
//! ladder; its last at the last message recorded, or at the end of what the
//! leg heard past it. A sample stands at the instant the judging model has
//! its listener hear it: where it arrived, a playout depth later under the
//! audio model. The rest is silent, telephone events too.
//!
//! What a leg's endpoint took and its file does not hold is stated on the
//! leg, with the reason; a leg that took nothing the file can hold has none.

use std::collections::BTreeMap;
use std::path::Path;

use media_harness::player::Tape;
use pivot_schema::bundle::RecordedMessage;
use rtp_trace::MediaTrace;
use serde::{Deserialize, Serialize};

use super::director::LegRun;
use super::keep::{self, DIR};
use super::received::{self, Lack, SentBy};
use super::report::MediaReport;
use super::wave;

/// A file of all that a leg heard: its path in the bundle, and its samples
/// at `rate`, the first at the start of the run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListenerFile {
    pub file: String,
    pub samples: u64,
    pub rate: u32,
}

/// The audio the leg `leg` heard: its file, and all that its endpoint took
/// and the file does not hold, or why there is none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListenerAudio {
    pub leg: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audio: Option<ListenerFile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lacks: Vec<Lack>,
}

/// A run's clock as its recording tells it, in microseconds from its start:
/// each leg's first message, and the last of all.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RunClock {
    first_us: BTreeMap<String, u64>,
    last_us: u64,
}

impl RunClock {
    /// The clock of the messages of `ladders`, by leg.
    pub fn of(ladders: &BTreeMap<String, Vec<RecordedMessage>>) -> Self {
        let first = |messages: &Vec<RecordedMessage>| messages.iter().map(|m| m.at_us).min();
        let last_us = ladders.values().flatten().map(|message| message.at_us).max();
        Self {
            first_us: ladders
                .iter()
                .filter_map(|(leg, messages)| Some((leg.clone(), first(messages)?)))
                .collect(),
            last_us: last_us.unwrap_or(0),
        }
    }
}

/// One file per leg of `runs` written into the bundle at `out_dir`, together
/// under the bound of the audio kept, and stated on `report`, whose audio per
/// stream is kept already. Nothing is written where that keeping stated none,
/// or where no endpoint said or took anything. A file that cannot be written
/// ends it: it is removed, and the error is returned for the cell to fail on.
pub fn keep(
    out_dir: &Path,
    report: &mut MediaReport,
    trace: &MediaTrace,
    runs: &[LegRun],
    clock: &RunClock,
) -> Result<(), String> {
    let depth_ms = report.playout_depth_ms.unwrap_or(0);
    let is_said = report.figures.streams.iter().any(|stream| stream.sent > 0);
    let is_taken = report.figures.legs.iter().any(|leg| leg.heard > 0);
    let Some(kept) = report.audio_kept.as_mut().filter(|_| is_said || is_taken) else {
        return Ok(());
    };
    let sent = SentBy::of(trace, runs);
    let mut writing = Writing { out_dir, max_bytes: kept.max_bytes, used: 0, names: Vec::new() };
    for run in runs {
        let leg = &run.plan.leg;
        let tape = run.tape_on(None);
        let mut lacks = received::lacks(run, &tape, trace, runs, &sent);
        let heard = if tape.packets.is_empty() && !lacks.is_empty() {
            None
        } else {
            let placed = heard(run, &tape, trace, clock, depth_ms);
            match placed.and_then(|samples| writing.fits(leg, &samples).map(|()| samples)) {
                Ok(samples) => Some(samples),
                Err(why) => {
                    lacks.push(Lack { why, streams: Vec::new() });
                    None
                }
            }
        };
        let audio = heard.map(|samples| writing.file(leg, &samples)).transpose()?;
        kept.listeners.push(ListenerAudio { leg: leg.clone(), audio, lacks });
    }
    Ok(())
}

/// What `run`'s endpoint heard, `tape` its tape, over the whole call; why it
/// has no place there where it has none.
fn heard(
    run: &LegRun,
    tape: &Tape,
    trace: &MediaTrace,
    clock: &RunClock,
    depth_ms: u64,
) -> Result<Vec<i16>, String> {
    let first_us = clock.first_us.get(&run.plan.leg).copied();
    let mut samples = received::audio(run, tape, trace, first_us, depth_ms).ok_or_else(|| {
        format!("{} packet(s) with no place on the clock of the messages", tape.packets.len())
    })?;
    samples.resize(samples.len().max(samples_at(clock.last_us)), 0);
    Ok(samples)
}

/// The files being written into a bundle, together under a bound.
struct Writing<'a> {
    out_dir: &'a Path,
    max_bytes: u64,
    used: u64,
    names: Vec<String>,
}

impl Writing<'_> {
    /// Whether `samples`, what `leg` heard, may be written; why not where
    /// they may not.
    fn fits(&self, leg: &str, samples: &[i16]) -> Result<(), String> {
        let name = name_of(leg);
        if self.names.contains(&name) {
            return Err(format!("another leg has the file name {name}"));
        }
        if self.used.saturating_add(bytes_of(samples)) > self.max_bytes {
            return Err(format!("the files of one case are held to {} bytes", self.max_bytes));
        }
        Ok(())
    }

    /// `samples`, what `leg` heard, written.
    fn file(&mut self, leg: &str, samples: &[i16]) -> Result<ListenerFile, String> {
        let name = name_of(leg);
        let wav = wave::wav(samples)
            .ok_or_else(|| format!("keep audio: {name} passes what a WAV header states"))?;
        keep::write_file(self.out_dir, &name, &wav)?;
        self.used = self.used.saturating_add(bytes_of(samples));
        let file = format!("{DIR}/{name}");
        self.names.push(name);
        let samples = u64::try_from(samples.len()).unwrap_or(u64::MAX);
        Ok(ListenerFile { file, samples, rate: wave::RATE })
    }
}

fn bytes_of(samples: &[i16]) -> u64 {
    wave::file_bytes(u64::try_from(samples.len()).unwrap_or(u64::MAX))
}

/// The samples from the start of the run to `us` microseconds after it.
fn samples_at(us: u64) -> usize {
    usize::try_from(us.saturating_mul(u64::from(wave::RATE)) / 1_000_000).unwrap_or(usize::MAX)
}

/// The name of the file of what `leg` heard: a character that is no letter,
/// digit, `-`, `_` or `.` written `_`.
fn name_of(leg: &str) -> String {
    let safe = |c: char| if c.is_ascii_alphanumeric() || "-_.".contains(c) { c } else { '_' };
    format!("heard-by-{}.wav", leg.chars().map(safe).collect::<String>())
}

/// Whether `name` is one this module writes.
pub(super) fn is_kept(name: &str) -> bool {
    name.strip_prefix("heard-by-").and_then(|rest| rest.strip_suffix(".wav")).is_some_and(|leg| {
        !leg.is_empty() && leg.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    })
}

#[cfg(test)]
#[path = "listeners_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "listeners_received_tests.rs"]
mod received_tests;
