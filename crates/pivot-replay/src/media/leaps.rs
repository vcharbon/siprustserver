//! Clean numbering (§12.2): what the system sends a leg that states it never
//! leaps under one SSRC, whatever addresses it comes from and goes to. Pure.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

use pivot_schema::bundle::Failure;
use rtp_rules::{check, Formats, Kind, Options, Tolerance};
use rtp_trace::{MediaRecord, MediaTrace};
use scenario_harness::ListenerQuality;

use super::director::LegRun;
use super::figures::arrivals;

/// How far a timestamp may stand from the time before it is a leap, in ms:
/// what a receiver's buffer does not absorb.
const LEAP_MS: u64 = 1000;

/// A leg's leaps in one field: how many, and the first.
type Leaps = Option<(u64, String)>;

/// A failure for each field in which what the system sent a leg of `runs`
/// that states clean numbering leapt under one SSRC: a timestamp more than
/// [`LEAP_MS`] off the time, or a sequence number off it by packets worth
/// more than `quality` fails past.
pub(super) fn leapt(
    trace: &MediaTrace,
    runs: &[LegRun],
    formats: &Formats,
    quality: ListenerQuality,
) -> Vec<Failure> {
    let clean = runs.iter().filter(|run| run.plan.clean_numbering);
    clean
        .flat_map(|run| {
            let heard = as_one_flow(trace, runs, run);
            let fails_past_ms = u64::try_from(quality.fails_past.as_millis()).unwrap_or(u64::MAX);
            let sequence = in_sequence(&heard, u64::from(run.plan.ptime_ms()), fails_past_ms);
            [("sequence", sequence), ("timestamp", in_timestamp(&heard, formats))]
                .into_iter()
                .filter_map(|(field, leaps)| {
                    let (count, first) = leaps?;
                    let (leg, field) = (run.plan.leg.clone(), field.to_string());
                    Some(Failure::MediaLeapt { leg, field, count, first })
                })
                .collect::<Vec<_>>()
        })
        .collect()
}

/// What the party of `run`, of `runs`, took, as if from one address to one other: a source
/// goes on in its numbering wherever either side moved.
fn as_one_flow(trace: &MediaTrace, runs: &[LegRun], run: &LegRun) -> MediaTrace {
    let hearing: BTreeSet<SocketAddr> = run.hears_at(None).into_iter().map(|(_, at)| at).collect();
    let taken = arrivals(trace, runs).filter(|record| hearing.contains(&record.to));
    let moved = |record: &MediaRecord| MediaRecord { from: run.local, to: run.local, ..*record };
    MediaTrace::new(taken.map(moved).collect())
}

/// The media rules' timestamp rule, at the tolerance of a leap.
fn in_timestamp(heard: &MediaTrace, formats: &Formats) -> Leaps {
    let tolerance = Tolerance { interval_ms: LEAP_MS, ..Tolerance::CAPTURE };
    let options = Options { tolerance, formats: formats.clone(), ..Options::screen_capture() };
    let report = check(heard, options);
    let steps = report.findings().iter().filter(|finding| finding.kind == Kind::TimestampStep);
    steps.fold(None, |leaps, finding| {
        let (count, first) = leaps.unwrap_or_else(|| (0, finding.fact.clone()));
        Some((finding.count.saturating_add(count), first))
    })
}

/// The steps of the sequence number that the time does not explain: forward
/// by more packets of `ptime_ms` than went by, or backward, by what
/// `past_ms` of audio holds.
fn in_sequence(heard: &MediaTrace, ptime_ms: u64, past_ms: u64) -> Leaps {
    let mut last: BTreeMap<u32, (u16, u64)> = BTreeMap::new();
    let mut leaps: Leaps = None;
    for record in heard.records() {
        let Some(rtp) = record.seen.rtp() else { continue };
        let seq = rtp.seq.get();
        let Some((before, at_ms)) = last.insert(rtp.ssrc.get(), (seq, record.at_ms)) else {
            continue;
        };
        let step = seq.wrapping_sub(before).cast_signed();
        let worth_ms = u64::from(step.unsigned_abs()).saturating_mul(ptime_ms);
        let elapsed_ms = record.at_ms.saturating_sub(at_ms);
        let off_ms = if step > 0 { worth_ms.saturating_sub(elapsed_ms) } else { worth_ms };
        if off_ms > past_ms {
            let (count, first) = leaps.take().unwrap_or_else(|| {
                (0, format!("sequence {seq} after {before} over {elapsed_ms} ms"))
            });
            leaps = Some((count.saturating_add(1), first));
        }
    }
    leaps
}

#[cfg(test)]
#[path = "leaps_tests.rs"]
mod tests;
