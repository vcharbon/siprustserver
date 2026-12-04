//! A shape-mode cell's kept audio: where its lane asks for it, what each
//! taped stream's listener heard ([`super::tape`]) as one WAV file
//! ([`super::wave`]) under the bundle's [`DIR`], `stream-<index>.wav` by the
//! stream's index in the document, each file named in `media.json` once it
//! is written.
//!
//! Only the replay's own synthetic audio is ever kept: the writer refuses a
//! report whose mode is not `shape` or whose audio is not `synthetic`, and
//! the tape places nothing but what the stream's own player sent. A cell's
//! files together hold the lane's byte bound at most: a stream whose file
//! would pass it is not written, and counted.

use std::collections::BTreeSet;
use std::path::Path;

use rtp_trace::MediaTrace;
use serde::{Deserialize, Serialize};

use super::director::LegRun;
use super::report::MediaReport;
use super::{tape, wave};
use crate::spec::{AudioKeeping, KeepAudio};
use crate::Failure;

/// The bundle's directory of kept audio.
pub const DIR: &str = "media";

/// The file that keeps what a stream's listener heard: its path in the
/// bundle, the instant its first sample stands at in ms after the stream's
/// due instant (the stream's `first_sent_ms`), and its samples at `rate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamAudio {
    pub file: String,
    pub starts_after_due_ms: u64,
    pub samples: u64,
    pub rate: u32,
}

/// What a cell kept of what its listeners heard: at `level`, files of
/// `max_bytes` together at most, `dropped_streams` taped streams not
/// written for that bound, and `untaped` packets its listeners heard past
/// their tape's bound, silent in the files. Under `failing` the campaign
/// removes the files of a cell whose final status passes and leaves this
/// report as written: a file it names may be gone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioKept {
    pub level: KeepAudio,
    pub max_bytes: u64,
    pub dropped_streams: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub untaped: u64,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// What `runs`' listeners heard of each taped stream of `report`, written
/// as WAV files into the bundle at `out_dir` under `keeping`'s bound, each
/// named on its stream, and what was kept stated on `report`. Refused where
/// `report`'s audio is not shape mode's synthetic one; what kept a file
/// from being written, where one was not.
pub fn keep(
    out_dir: &Path,
    report: &mut MediaReport,
    trace: &MediaTrace,
    runs: &[LegRun],
    keeping: AudioKeeping,
) -> Result<(), String> {
    if report.mode != "shape" || report.audio != "synthetic" {
        return Err(format!(
            "keep audio: a report of {} mode with {} audio; only shape mode's synthetic audio is \
             kept",
            report.mode, report.audio
        ));
    }
    let mut used = 0u64;
    let mut dropped = 0u64;
    let mut written: BTreeSet<String> = BTreeSet::new();
    for taped in tape::taped(&report.figures, trace, runs) {
        let Some(stream) = report.figures.streams.get(taped.at) else { continue };
        let file = format!("{DIR}/stream-{}.wav", stream.stream);
        let span = taped.span();
        let bytes = wave::file_bytes(span);
        let fits = used.saturating_add(bytes) <= keeping.max_bytes;
        let wav = if fits { wave::wav(&taped.heard(trace)) } else { None };
        let Some(wav) = wav.filter(|_| !written.contains(&file)) else {
            dropped = dropped.saturating_add(1);
            continue;
        };
        let dir = out_dir.join(DIR);
        std::fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
        std::fs::write(out_dir.join(&file), wav).map_err(|e| format!("write {file}: {e}"))?;
        used = used.saturating_add(bytes);
        let starts_after_due_ms = stream.first_sent_ms.unwrap_or(0);
        let audio = StreamAudio {
            file: file.clone(),
            starts_after_due_ms,
            samples: span,
            rate: wave::RATE,
        };
        if let Some(stream) = report.figures.streams.get_mut(taped.at) {
            stream.audio = Some(audio);
        }
        written.insert(file);
    }
    let untaped = runs.iter().fold(0u64, |sum, run| sum.saturating_add(run.tape.dropped));
    report.audio_kept = Some(AudioKept {
        level: keeping.level,
        max_bytes: keeping.max_bytes,
        dropped_streams: dropped,
        untaped,
    });
    Ok(())
}

/// Removes the audio a previous cell kept in the bundle at `out_dir`, so
/// that only the cell writing some holds any.
pub fn clear(out_dir: &Path) -> Result<(), Failure> {
    match std::fs::remove_dir_all(out_dir.join(DIR)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(Failure::Environment(format!("remove a previous {DIR}/: {e}"))),
    }
}

#[cfg(test)]
#[path = "keep_tests.rs"]
mod tests;
