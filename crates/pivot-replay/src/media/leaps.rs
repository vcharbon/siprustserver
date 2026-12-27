//! Clean numbering (§12.2): what the system sends a leg that states it never
//! leaps under one SSRC, whatever addresses it comes from and goes to. Time
//! that went by between two packets, or did not, where the party that sent them
//! sent them as far apart is no leap of the system's. Pure.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

use pivot_schema::bundle::Failure;
use pivot_schema::media::Continues;
use rtp_rules::{check, Formats, Kind, Options, Tolerance};
use rtp_trace::{MediaRecord, MediaTrace};
use scenario_harness::ListenerQuality;

use super::director::LegRun;
use super::figures::{arrivals, numbered, Numbered};
use super::plan::{LegPlan, Played};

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
            let fails_past_ms = u64::try_from(quality.fails_past.as_millis()).unwrap_or(u64::MAX);
            let ptime_ms = u64::from(run.plan.ptime_ms());
            let taken = as_one_flow(trace, runs, run);
            let sent = Sent::by(trace, runs, formats, (ptime_ms, fails_past_ms));
            let heard = sent.parted(taken);
            let sequence = in_sequence(&heard, ptime_ms, fails_past_ms);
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
fn as_one_flow(trace: &MediaTrace, runs: &[LegRun], run: &LegRun) -> Vec<MediaRecord> {
    let hearing: BTreeSet<SocketAddr> = run.hears_at(None).into_iter().map(|(_, at)| at).collect();
    let taken = arrivals(trace, runs).filter(|record| hearing.contains(&record.to));
    let moved = |record: &MediaRecord| MediaRecord { from: run.local, to: run.local, ..*record };
    taken.map(moved).collect()
}

/// A packet as its party sent it.
#[derive(Debug, Clone, Copy)]
struct Original {
    /// Its place among those of its source.
    place: usize,
    at_ms: u64,
    /// How often its source leapt in its own numbering up to it. An order its
    /// party gave its packets is none, where no stream of that party's leaps.
    leaps: usize,
}

/// What the parties of a call sent, by its numbering.
struct Sent {
    packets: BTreeMap<Numbered, Original>,
    ptime_ms: u64,
    past_ms: u64,
}

impl Sent {
    fn by(
        trace: &MediaTrace,
        runs: &[LegRun],
        formats: &Formats,
        (ptime_ms, past_ms): (u64, u64),
    ) -> Self {
        let bound: BTreeSet<SocketAddr> = runs.iter().flat_map(LegRun::bound_at).collect();
        let leaping = runs.iter().filter(|run| scripts_a_leap(&run.plan));
        let leaping: BTreeSet<SocketAddr> = leaping.flat_map(LegRun::bound_at).collect();
        let mut packets: BTreeMap<Numbered, Original> = BTreeMap::new();
        let mut last: BTreeMap<u32, (&MediaRecord, Original)> = BTreeMap::new();
        let sent = || trace.records().iter().filter(|record| bound.contains(&record.from));
        let numbers: BTreeSet<Numbered> = sent().filter_map(numbered).collect();
        for record in sent() {
            let Some(number) = numbered(record) else { continue };
            let first = Original { place: 0, at_ms: record.at_ms, leaps: 0 };
            let original = last.get(&number.0).map_or(first, |(before, last)| {
                let leapt = leaps_itself(before, record, formats, (ptime_ms, past_ms))
                    && (leaping.contains(&record.from) || !out_of_order(before, record, &numbers));
                let (place, leaps) = (last.place + 1, last.leaps + usize::from(leapt));
                Original { place, at_ms: record.at_ms, leaps }
            });
            last.insert(number.0, (record, original));
            packets.entry(number).or_insert(original);
        }
        Self { packets, ptime_ms, past_ms }
    }

    /// `taken` as a trace, a new flow where time or numbers went by, past what a
    /// listener may miss, as they did where the party sent the two packets: no
    /// rule compares them.
    fn parted(&self, taken: Vec<MediaRecord>) -> MediaTrace {
        let mut last: BTreeMap<u32, (MediaRecord, u16)> = BTreeMap::new();
        let parted = taken.into_iter().map(|record| {
            let Some(number) = numbered(&record) else { return record };
            let flow = last.get(&number.0).map_or(0, |(before, flow)| {
                let parts = self.jumps(before, &record) && self.sent_alike(before, &record);
                flow.wrapping_add(u16::from(parts))
            });
            last.insert(number.0, (record, flow));
            let to = SocketAddr::new(record.to.ip(), record.to.port().wrapping_add(flow));
            MediaRecord { to, ..record }
        });
        MediaTrace::new(parted.collect())
    }

    /// Whether more than a listener may miss went by between the two, in time or
    /// in packets.
    fn jumps(&self, before: &MediaRecord, now: &MediaRecord) -> bool {
        let seq = |record: &MediaRecord| record.seen.rtp().map(|rtp| rtp.seq.get());
        let step = seq(before).zip(seq(now)).map_or(0, |(one, other)| other.wrapping_sub(one));
        let worth_ms = u64::from(step.cast_signed().unsigned_abs()).saturating_mul(self.ptime_ms);
        now.at_ms.saturating_sub(before.at_ms).max(worth_ms) > self.past_ms
    }

    /// Whether the party sent `now` after `before`, in a numbering without a
    /// leap of its own, as long after it as it came.
    fn sent_alike(&self, before: &MediaRecord, now: &MediaRecord) -> bool {
        let of = |record| self.packets.get(&numbered(record)?);
        let Some((one, other)) = of(before).zip(of(now)) else { return false };
        let sent_apart_ms = other.at_ms.saturating_sub(one.at_ms);
        let came_apart_ms = now.at_ms.saturating_sub(before.at_ms);
        one.place < other.place
            && one.leaps == other.leaps
            && sent_apart_ms.abs_diff(came_apart_ms) <= self.past_ms
    }
}

/// Whether a stream the party of `plan` plays leaps in the numbering it goes on in.
fn scripts_a_leap(plan: &LegPlan) -> bool {
    let continues = |played: &Played| played.stream.play.as_ref().and_then(|play| play.continues);
    plan.plays.iter().filter_map(continues).any(|continues| continues != Continues::default())
}

/// Whether a party that sent `before`, then `now`, leapt in its numbering: its
/// timestamp ahead of the time by more than [`LEAP_MS`] or as far back, or
/// its sequence number by what `past_ms` of packets of `ptime_ms` holds.
fn leaps_itself(
    before: &MediaRecord,
    now: &MediaRecord,
    formats: &Formats,
    (ptime_ms, past_ms): (u64, u64),
) -> bool {
    let (Some(one), Some(other)) = (before.seen.rtp(), now.seen.rtp()) else { return false };
    let signed = |ms: u64| i64::try_from(ms).unwrap_or(i64::MAX);
    let elapsed_ms = signed(now.at_ms.saturating_sub(before.at_ms));
    let rate = formats.of(other.payload_type).map_or(8000, |format| format.clock_rate);
    let ticks = i64::from(one.timestamp.distance(other.timestamp));
    let step_ms = ticks.saturating_mul(1000).checked_div(i64::from(rate)).unwrap_or(0);
    let numbers = i64::from(other.seq.get().wrapping_sub(one.seq.get()).cast_signed());
    let worth_ms = numbers.saturating_mul(signed(ptime_ms));
    let leaps = |step_ms: i64, past_ms: u64| {
        step_ms.saturating_sub(elapsed_ms) > signed(past_ms) || step_ms < -signed(past_ms)
    };
    leaps(step_ms, LEAP_MS) || leaps(worth_ms, past_ms)
}

/// Whether a party that sent `before`, then `now`, sent at another time one of the
/// packets numbered and timed between them, by the `numbers` it sent: the two
/// left it out of their order, in one numbering.
fn out_of_order(before: &MediaRecord, now: &MediaRecord, numbers: &BTreeSet<Numbered>) -> bool {
    let (Some(one), Some(other)) = (before.seen.rtp(), now.seen.rtp()) else { return false };
    let step = other.seq.get().wrapping_sub(one.seq.get()).cast_signed();
    let (low, high) = if step > 0 { (one, other) } else { (other, one) };
    let ticks = low.timestamp.distance(high.timestamp);
    let timed = |at: u32| (0..=ticks).contains(&at.wrapping_sub(low.timestamp.get()).cast_signed());
    let ssrc = low.ssrc.get();
    (1..step.unsigned_abs()).any(|nth| {
        let seq = low.seq.get().wrapping_add(nth);
        numbers.range((ssrc, seq, 0)..=(ssrc, seq, u32::MAX)).any(|(.., at)| timed(*at))
    })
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
    let mut last: BTreeMap<(u32, SocketAddr), (u16, u64)> = BTreeMap::new();
    let mut leaps: Leaps = None;
    for record in heard.records() {
        let Some(rtp) = record.seen.rtp() else { continue };
        let seq = rtp.seq.get();
        let Some((before, at_ms)) = last.insert((rtp.ssrc.get(), record.to), (seq, record.at_ms))
        else {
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

#[cfg(test)]
#[path = "leaps_order_tests.rs"]
mod order_tests;
