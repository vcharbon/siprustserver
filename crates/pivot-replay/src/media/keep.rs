//! A shape-mode cell's kept audio: where its lane asks for it, what each
//! taped stream's listener heard ([`super::tape`]) as one WAV file
//! ([`super::wave`]) under the bundle's [`DIR`], `stream-<index>.wav` by the
//! stream's index in the document, each file named in `media.json` once it
//! is written.
//!
//! Only the replay's own synthetic audio is ever kept: the writer refuses a
//! cell played under any mode but shape mode, or one a leg of which said
//! anything but the synthetic voice ([`super::voice`]), each decided by an
//! exhaustive match; and the tape places nothing but what the stream's own
//! player sent. Under the audio model a file keeps instead what the
//! stream's listener played out, the receiver's output (`media::audio`),
//! from the instant the stream's first frame plays: what the endpoint
//! played, any source of the system's own mixed in; a stream it left
//! unverified keeps no file. A cell's files together
//! hold the lane's byte bound at most:
//! a stream whose file would pass it is not written, and counted. Beside
//! them stands one file per listener ([`super::listeners`]). The
//! keeping owns the files of both kinds under a [`DIR`] that is a
//! directory of the bundle's own, never a link, and nothing else there.

use std::collections::BTreeSet;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rtp_trace::MediaTrace;
use serde::{Deserialize, Serialize};

use super::director::LegRun;
use super::figures::StreamFigures;
use super::listeners::{self, LeftOut, ListenerAudio};
use super::report::MediaReport;
use super::voice::Voice;
use super::{audio, tape, wave};
use crate::spec::{AudioKeeping, JudgedBy, KeepAudio, MediaReplay};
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
/// `max_bytes` together at most; `dropped_streams` taped streams not
/// written, each one whose file would pass that bound, would pass the 4 GiB
/// a WAV header states, or bears a name already written; and `untaped`
/// packets its listeners heard past their tape's bound, silent in the
/// files. `listeners` are the files of all that each leg heard, `max_bytes`
/// together too, `dropped_listeners` the legs whose file is not written for
/// the reasons a stream's is not, and `left_out` the streams heard that no
/// listener's file holds. Under `failing` the campaign removes the files of a cell whose
/// final status passes and leaves this report as written: a file it names
/// may be gone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioKept {
    pub level: KeepAudio,
    pub max_bytes: u64,
    pub dropped_streams: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub untaped: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub listeners: Vec<ListenerAudio>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dropped_listeners: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub left_out: Vec<LeftOut>,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// What `runs`' listeners heard of each taped stream of `report`, written
/// as WAV files into the bundle at `out_dir` under `keeping`'s bound, each
/// named on its stream once whole, and what was kept stated on `report`.
/// Refused, nothing written or stated, where the cell's mode or a leg's
/// voice is not one whose audio is kept. A file that cannot be written ends
/// the keeping: it is removed, the files before it stay named, what was
/// kept is stated, and the error is returned for the cell to fail on.
pub fn keep(
    out_dir: &Path,
    report: &mut MediaReport,
    trace: &MediaTrace,
    runs: &[LegRun],
    keeping: AudioKeeping,
) -> Result<(), String> {
    if let Some(why) = refused(report.mode, runs) {
        return Err(why);
    }
    let mut dropped = 0u64;
    let written = write(out_dir, report, trace, runs, keeping.max_bytes, &mut dropped);
    let untaped = runs.iter().fold(0u64, |sum, run| sum.saturating_add(run.tape_on(None).dropped));
    report.audio_kept = Some(AudioKept {
        level: keeping.level,
        max_bytes: keeping.max_bytes,
        dropped_streams: dropped,
        untaped,
        listeners: Vec::new(),
        dropped_listeners: Vec::new(),
        left_out: Vec::new(),
    });
    written
}

/// Why the audio of `runs`, played under `mode`, is not kept; `None` where
/// it is: shape mode's, each leg saying the synthetic voice.
fn refused(mode: MediaReplay, runs: &[LegRun]) -> Option<String> {
    match mode {
        MediaReplay::Shape => {}
        MediaReplay::None => return Some("keep audio: the lane replays no media".into()),
    }
    runs.iter().find_map(|run| match run.voice {
        Voice::Synthetic => None,
        Voice::Unstated => Some(format!(
            "keep audio: leg {}'s audio is of no stated source; only the replay's synthetic \
             audio is kept",
            run.plan.leg
        )),
    })
}

/// Each taped stream's file written under `max_bytes` together and named on
/// its stream, `dropped` counting each not written; the first write that
/// fails ends it, its file removed.
fn write(
    out_dir: &Path,
    report: &mut MediaReport,
    trace: &MediaTrace,
    runs: &[LegRun],
    max_bytes: u64,
    dropped: &mut u64,
) -> Result<(), String> {
    let mut used = 0u64;
    let mut written: BTreeSet<String> = BTreeSet::new();
    for taped in tape::taped(&report.figures, trace, runs) {
        let Some(stream) = report.figures.streams.get(taped.at) else { continue };
        if stream.unverified.is_some() {
            continue;
        }
        let name = format!("stream-{}.wav", stream.stream);
        let file = format!("{DIR}/{name}");
        let span = taped.span();
        let bytes = wave::file_bytes(span);
        let fits = used.saturating_add(bytes) <= max_bytes;
        let kept = fits.then(|| heard(report, stream, &taped, (trace, runs))).flatten();
        let Some((starts_after_due_ms, samples)) = kept else {
            *dropped = dropped.saturating_add(1);
            continue;
        };
        let wav = wave::wav(&samples);
        let Some(wav) = wav.filter(|_| !written.contains(&file)) else {
            *dropped = dropped.saturating_add(1);
            continue;
        };
        write_file(out_dir, &name, &wav)?;
        used = used.saturating_add(bytes);
        let Some(stream) = report.figures.streams.get_mut(taped.at) else { continue };
        stream.audio = Some(StreamAudio {
            file: file.clone(),
            starts_after_due_ms,
            samples: span,
            rate: wave::RATE,
        });
        written.insert(file);
    }
    Ok(())
}

/// What the listener of `stream`, `taped`, heard of it, silent where it heard
/// none, and the instant of the first sample in ms after the stream's due
/// instant; `None` where the audio model finds the playout not whole.
pub(super) fn heard(
    report: &MediaReport,
    stream: &StreamFigures,
    taped: &tape::Taped<'_>,
    (trace, runs): (&MediaTrace, &[LegRun]),
) -> Option<(u64, Vec<i16>)> {
    match played_out_at(report) {
        Some(depth) => audio::kept(stream, (trace, runs, depth), taped.span()),
        None => Some((stream.first_sent_ms.unwrap_or(0), taped.heard(trace))),
    }
}

/// `wav` written as `name` under the [`DIR`] of the bundle at `out_dir`; the
/// file removed where that fails.
pub(super) fn write_file(out_dir: &Path, name: &str, wav: &[u8]) -> Result<(), String> {
    let path = own_dir(out_dir)?.join(name);
    std::fs::write(&path, wav).map_err(|e| {
        std::fs::remove_file(&path).ok();
        format!("keep audio: write {DIR}/{name}: {e}")
    })
}

/// The playout depth the audio model judged `report` at, where it did: its
/// files keep what each listener played out, not the packets placed.
fn played_out_at(report: &MediaReport) -> Option<Duration> {
    match report.judged_by {
        JudgedBy::Packets => None,
        JudgedBy::Audio => Some(Duration::from_millis(report.playout_depth_ms.unwrap_or(0))),
    }
}

/// The bundle's [`DIR`], made where absent; refused where anything but a
/// directory stands at it, a link to one included.
fn own_dir(out_dir: &Path) -> Result<PathBuf, String> {
    let dir = out_dir.join(DIR);
    match std::fs::symlink_metadata(&dir) {
        Ok(meta) if meta.is_dir() => Ok(dir),
        Ok(_) => {
            Err(format!("keep audio: {} is not a directory of the bundle's own", dir.display()))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => match std::fs::create_dir(&dir) {
            Ok(()) => Ok(dir),
            Err(e) => Err(format!("keep audio: create {}: {e}", dir.display())),
        },
        Err(e) => Err(format!("keep audio: {}: {e}", dir.display())),
    }
}

/// Removes the audio a previous cell kept in the bundle at `out_dir`: each
/// file the keeping writes in its [`DIR`], then the directory where that
/// leaves it empty. Nothing else is touched: a [`DIR`] that is no directory
/// (a file, a link) stands as it is, and so does any other file in it.
pub fn clear(out_dir: &Path) -> Result<(), Failure> {
    let dir = out_dir.join(DIR);
    if !std::fs::symlink_metadata(&dir).is_ok_and(|meta| meta.is_dir()) {
        return Ok(());
    }
    let failed = |e: std::io::Error| Failure::Environment(format!("clear a previous {DIR}/: {e}"));
    for entry in std::fs::read_dir(&dir).map_err(failed)? {
        let entry = entry.map_err(failed)?;
        let kept = entry.file_name().to_str().is_some_and(is_kept);
        if kept && entry.file_type().map_err(failed)?.is_file() {
            std::fs::remove_file(entry.path()).map_err(failed)?;
        }
    }
    if std::fs::read_dir(&dir).map_err(failed)?.next().is_none() {
        std::fs::remove_dir(&dir).map_err(failed)?;
    }
    Ok(())
}

/// Whether `name` is one the keeping writes: `stream-<digits>.wav`, or a
/// listener's.
fn is_kept(name: &str) -> bool {
    listeners::is_kept(name) || is_a_stream_s(name)
}

fn is_a_stream_s(name: &str) -> bool {
    name.strip_prefix("stream-")
        .and_then(|rest| rest.strip_suffix(".wav"))
        .is_some_and(|index| !index.is_empty() && index.bytes().all(|b| b.is_ascii_digit()))
}

#[cfg(test)]
#[path = "keep_tests.rs"]
pub(super) mod tests;
