//! What each listener of a shape-mode cell heard over its whole call, one WAV
//! file per leg beside the files per stream ([`super::keep`]):
//! `heard-by-<leg>.wav` under the bundle's [`DIR`].
//!
//! Its first sample stands at the start of the run, the zero of the
//! recording's `at_us`, so that second 2 of the file is second 2 of the
//! ladder; its last at the last message recorded, or at the end of what was
//! heard past it. Each stream stands at its start step's first recorded
//! message, plus the step's offset, plus its own file's; every other sample
//! is silent. Streams heard at once are added, a sample past 16 bits held at
//! the bound. Under the audio model a stream's samples are already all that
//! its listener's socket played out, so those of one socket are laid over one
//! another, and only sockets are added.
//!
//! A cell none of whose streams carries audio the keeping decodes writes no
//! such file. A stream heard whose audio no file holds is named with the
//! reason, never given as silence.

use std::collections::BTreeMap;
use std::path::Path;

use pivot_schema::bundle::RecordedMessage;
use pivot_schema::media::StreamStart;
use rtp_trace::MediaTrace;
use serde::{Deserialize, Serialize};

use super::director::LegRun;
use super::figures::StreamFigures;
use super::keep::{self, DIR};
use super::report::MediaReport;
use super::{tape, wave};
use crate::spec::JudgedBy;

/// The samples of a millisecond.
const PER_MS: u64 = 8;

/// The file of all that the leg `leg` heard: its path in the bundle, and its
/// samples at `rate`, the first at the start of the run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListenerAudio {
    pub leg: String,
    pub file: String,
    pub samples: u64,
    pub rate: u32,
}

/// A stream heard whose audio its listener's file does not hold, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeftOut {
    /// Its index in the document's `media.streams`.
    pub stream: usize,
    pub why: String,
}

/// A run's clock as its recording tells it, in microseconds from its start:
/// when each step was first recorded, and the last message.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RunClock {
    steps: BTreeMap<String, u64>,
    last_us: u64,
}

impl RunClock {
    /// The clock of the messages of `ladders`, by leg.
    pub fn of(ladders: &BTreeMap<String, Vec<RecordedMessage>>) -> Self {
        let mut clock = Self::default();
        for message in ladders.values().flatten() {
            clock.last_us = clock.last_us.max(message.at_us);
            if let Some(step) = &message.step {
                let first = clock.steps.entry(step.clone()).or_insert(message.at_us);
                *first = message.at_us.min(*first);
            }
        }
        clock
    }

    /// The instant a stream of `start` falls due; `None` where its step was
    /// not recorded.
    fn due_us(&self, start: &StreamStart) -> Option<u64> {
        let step = self.steps.get(&start.step)?;
        Some(step.saturating_add(u64::try_from(start.after_us).unwrap_or(0)))
    }
}

/// What a listener heard of one stream: its samples, the first `at` samples
/// after the start of the run.
struct Heard {
    leg: String,
    /// What it is laid over the others of; each its own where streams add.
    track: (Option<String>, usize),
    at: usize,
    samples: Vec<i16>,
}

/// One file per leg of `runs` written into the bundle at `out_dir`, together
/// under the bound of the audio kept, and stated on `report`, whose audio per
/// stream is kept already. Nothing is written where that keeping stated none.
/// A file that cannot be written ends it: it is removed, and the error is
/// returned for the cell to fail on.
pub fn keep(
    out_dir: &Path,
    report: &mut MediaReport,
    trace: &MediaTrace,
    runs: &[LegRun],
    clock: &RunClock,
) -> Result<(), String> {
    let Some(max_bytes) = report.audio_kept.as_ref().map(|kept| kept.max_bytes) else {
        return Ok(());
    };
    let (heard, left_out) = heard(report, trace, runs, clock);
    let decoded = !tape::taped(&report.figures, trace, runs).is_empty();
    let Some(kept) = report.audio_kept.as_mut() else { return Ok(()) };
    kept.left_out = left_out;
    if !decoded {
        return Ok(());
    }
    let mut used = 0u64;
    for run in runs {
        let leg = &run.plan.leg;
        let own: Vec<&Heard> = heard.iter().filter(|one| one.leg == *leg).collect();
        let ends = own.iter().map(|one| one.at.saturating_add(one.samples.len())).max();
        let len = samples_at(clock.last_us).max(ends.unwrap_or(0));
        let bytes = wave::file_bytes(u64::try_from(len).unwrap_or(u64::MAX));
        let file = format!("{DIR}/{}", name_of(leg));
        let fits = used.saturating_add(bytes) <= max_bytes
            && !kept.listeners.iter().any(|written| written.file == file);
        let Some(wav) = fits.then(|| wave::wav(&mixed(own, len))).flatten() else {
            kept.dropped_listeners.push(leg.clone());
            continue;
        };
        keep::write_file(out_dir, &name_of(leg), &wav)?;
        used = used.saturating_add(bytes);
        kept.listeners.push(ListenerAudio {
            leg: leg.clone(),
            file,
            samples: u64::try_from(len).unwrap_or(u64::MAX),
            rate: wave::RATE,
        });
    }
    Ok(())
}

/// What each listener of `report` heard of each stream, on `clock`, and each
/// stream heard that no file holds.
fn heard(
    report: &MediaReport,
    trace: &MediaTrace,
    runs: &[LegRun],
    clock: &RunClock,
) -> (Vec<Heard>, Vec<LeftOut>) {
    let mut taped: BTreeMap<usize, tape::Taped<'_>> = tape::taped(&report.figures, trace, runs)
        .into_iter()
        .map(|taped| (taped.at, taped))
        .collect();
    let mut placed = Vec::new();
    let mut left_out = Vec::new();
    for (at, stream) in report.figures.streams.iter().enumerate() {
        let Some(leg) = stream.to_leg.clone().filter(|_| stream.heard > 0) else { continue };
        let samples = match taped.remove(&at) {
            Some(taped) => keep::heard(report, stream, &taped, (trace, runs))
                .ok_or("what its listener played out is not whole"),
            None if stream.opaque => Err("its frames are of a codec that the rig does not decode"),
            None => Err("it carried no audio, only telephone events"),
        };
        let started = samples.and_then(|(after_due_ms, samples)| {
            let due = due_us(stream, runs, clock).ok_or("no message of its start is recorded")?;
            let after = usize::try_from(after_due_ms.saturating_mul(PER_MS)).unwrap_or(usize::MAX);
            Ok((samples_at(due).saturating_add(after), sounding(samples)))
        });
        match started {
            Ok((_, samples)) if samples.is_empty() => left_out.push(LeftOut {
                stream: stream.stream,
                why: "its packets reached the listener with other audio than they were sent with"
                    .into(),
            }),
            Ok((at, samples)) => placed.push(Heard {
                leg,
                track: match report.judged_by {
                    JudgedBy::Audio => (stream.on_socket.clone(), 0),
                    JudgedBy::Packets => (None, stream.stream),
                },
                at,
                samples,
            }),
            Err(why) => left_out.push(LeftOut { stream: stream.stream, why: why.into() }),
        }
    }
    (placed, left_out)
}

/// When `stream` fell due, on `clock`.
fn due_us(stream: &StreamFigures, runs: &[LegRun], clock: &RunClock) -> Option<u64> {
    let run = runs.iter().find(|run| run.plan.leg == stream.from_leg)?;
    let played = run.plan.plays.iter().find(|played| played.index == stream.stream)?;
    clock.due_us(&played.stream.start)
}

/// `samples` up to the last that is not silent.
fn sounding(mut samples: Vec<i16>) -> Vec<i16> {
    let len = samples.iter().rposition(|sample| *sample != 0).map_or(0, |last| last + 1);
    samples.truncate(len);
    samples
}

/// `len` samples of what `heard` gives: those of one track laid over one
/// another, the tracks added.
fn mixed(mut heard: Vec<&Heard>, len: usize) -> Vec<i16> {
    let mut all = vec![0i16; len];
    heard.sort_by(|a, b| a.track.cmp(&b.track));
    for of_one_track in heard.chunk_by(|a, b| a.track == b.track) {
        let mut track = vec![0i16; len];
        for one in of_one_track {
            for (slot, sample) in track.iter_mut().skip(one.at).zip(&one.samples) {
                if *sample != 0 {
                    *slot = *sample;
                }
            }
        }
        for (slot, sample) in all.iter_mut().zip(track) {
            *slot = slot.saturating_add(sample);
        }
    }
    all
}

/// The samples from the start of the run to `us` microseconds after it.
fn samples_at(us: u64) -> usize {
    usize::try_from(us.saturating_mul(PER_MS) / 1000).unwrap_or(usize::MAX)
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
