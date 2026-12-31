//! What a leg's endpoint took of the audio sent to it, whoever sent it: every
//! packet its tape holds, the system's own sources among them, at the instant
//! its listener heard it on the clock of the run's messages.
//!
//! A source's first packet stands where it arrived, a playout depth later
//! where one is given, and each other one where its timestamp puts it from
//! there, so that jitter leaves no hole. One that arrived over [`SLACK_MS`]
//! from there (a longer path, a jump of the timestamps) stands where it
//! arrived, at the earliest past what its source said before, and the ones
//! after it follow. Two sources heard at once are added, a sample past 16
//! bits held at the bound.
//!
//! What the endpoint took and its tape does not hold is told, with the
//! streams it is of. Telephone events carry no audio, and are not. Pure.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

use media_harness::player::{Codec, Tape};
use rtp_player_core::Limits;
use rtp_trace::MediaTrace;
use serde::{Deserialize, Serialize};

use super::director::LegRun;
use super::figures::{arrivals, numbered, sent_records, Numbered};
use super::listening::clock_shift_us;
use super::script::EVENT_PAYLOAD_TYPE;

/// The samples of a millisecond.
const PER_MS: i64 = 8;

/// How far from where its timestamp puts it a packet may have arrived.
const SLACK_MS: i64 = 200;

/// Audio that an endpoint took and that its leg's file does not hold: why,
/// and the streams of the document, by index, that some of it is of.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lack {
    pub why: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub streams: Vec<usize>,
}

/// The stream each packet sent by an endpoint of the cell is of.
pub(super) struct SentBy(BTreeMap<Numbered, usize>);

impl SentBy {
    pub(super) fn of(trace: &MediaTrace, runs: &[LegRun]) -> Self {
        let of_run = |run: &LegRun| {
            let indices: Vec<usize> = run.starts.iter().map(super::fold::Start::index).collect();
            indices.into_iter().zip(sent_records(trace, run)).collect::<Vec<_>>()
        };
        let each = runs.iter().flat_map(of_run).flat_map(|(index, records)| {
            records.into_iter().filter_map(numbered).map(move |n| (n, index))
        });
        Self(each.collect())
    }

    fn streams(&self, packets: &[Numbered]) -> Vec<usize> {
        let streams: BTreeSet<usize> =
            packets.iter().filter_map(|n| self.0.get(n)).copied().collect();
        streams.into_iter().collect()
    }
}

/// The audio of `tape`, the tape of `run`, from the start of the run, each
/// packet heard `depth_ms` after it arrived; `first_us` is the instant of the
/// leg's first message. `None` where the tape has no place on the clock of
/// the messages.
pub(super) fn audio(
    run: &LegRun,
    tape: &Tape,
    trace: &MediaTrace,
    first_us: Option<u64>,
    depth_ms: u64,
) -> Option<Vec<i16>> {
    if tape.packets.is_empty() {
        return Some(Vec::new());
    }
    let hearing = run.hears_at(None).into_iter().map(|(_, at)| at).collect();
    let to_run_us = i128::from(first_us?) - i128::from(run.first_ms?) * 1000;
    let shift_us = clock_shift_us(tape, &hearing, trace)? + to_run_us + i128::from(depth_ms) * 1000;
    let mut sources: BTreeMap<u32, Source> = BTreeMap::new();
    let mut placed: BTreeMap<u32, Vec<(usize, &[i16])>> = BTreeMap::new();
    for packet in &tape.packets {
        let at_us = i128::try_from(packet.at.as_micros()).unwrap_or(i128::MAX);
        let arrived = at_us.saturating_add(shift_us).max(0) * i128::from(PER_MS) / 1000;
        let arrived = i64::try_from(arrived).unwrap_or(i64::MAX);
        let len = i64::try_from(packet.samples.len()).unwrap_or(i64::MAX);
        let numbering = (packet.seq.get(), packet.timestamp.get());
        let source = sources.entry(packet.ssrc.get()).or_insert(Source::from(arrived, numbering));
        let at = usize::try_from(source.takes(arrived, numbering, len)).unwrap_or(0);
        placed.entry(packet.ssrc.get()).or_default().push((at, &packet.samples));
    }
    Some(mixed(&placed.into_values().collect::<Vec<_>>()))
}

/// Where a source's packets stand: the sample and the timestamp they are
/// placed from, its latest sequence number, and the end of what it said.
struct Source {
    from: i64,
    timestamp: u32,
    seq: u16,
    end: i64,
}

impl Source {
    fn from(arrived: i64, (seq, timestamp): (u16, u32)) -> Self {
        Self { from: arrived, timestamp, seq, end: arrived }
    }

    /// The sample at which its packet of `len` samples stands.
    fn takes(&mut self, arrived: i64, (seq, timestamp): (u16, u32), len: i64) -> i64 {
        let after = i64::from(timestamp.wrapping_sub(self.timestamp).cast_signed());
        let due = self.from.saturating_add(after);
        if seq.wrapping_sub(self.seq).cast_signed() < 0 {
            return due.max(0);
        }
        let at = if arrived.abs_diff(due) <= (SLACK_MS * PER_MS).unsigned_abs() {
            due
        } else {
            arrived.max(self.end)
        };
        *self = Self { from: at, timestamp, seq, end: at.saturating_add(len).max(self.end) };
        at.max(0)
    }
}

/// The packets of each source laid at their place, the sources added.
fn mixed(sources: &[Vec<(usize, &[i16])>]) -> Vec<i16> {
    let ends = sources.iter().flatten().map(|(at, samples)| at.saturating_add(samples.len()));
    let mut all = vec![0i16; ends.max().unwrap_or(0)];
    for packets in sources {
        let mut own = vec![0i16; all.len()];
        for (at, samples) in packets {
            for (slot, sample) in own.iter_mut().skip(*at).zip(*samples) {
                *slot = *sample;
            }
        }
        for (slot, sample) in all.iter_mut().zip(own) {
            *slot = slot.saturating_add(sample);
        }
    }
    all
}

/// The packets a leg's endpoint took and its tape does not hold.
#[derive(Default)]
struct Untaped {
    /// By payload type, those of none that is decoded.
    undecoded: BTreeMap<u8, Vec<Numbered>>,
    /// Those of the sources past what an endpoint reads.
    refused: Vec<Numbered>,
    /// The others, where the tape is full.
    past: Vec<Numbered>,
}

/// What `run`'s endpoint took that `tape`, its tape, does not hold, `sent`
/// telling whose it is.
pub(super) fn lacks(
    run: &LegRun,
    tape: &Tape,
    trace: &MediaTrace,
    runs: &[LegRun],
    sent: &SentBy,
) -> Vec<Lack> {
    let limits = Limits::default();
    let Untaped { undecoded, refused, past } = untaped(run, tape, trace, runs, limits);
    let lack = |why: String, packets: &[Numbered]| Lack { why, streams: sent.streams(packets) };
    let undecoded = undecoded.iter().map(|(payload_type, packets)| {
        let n = packets.len();
        let why =
            format!("{n} packet(s) of payload type {payload_type}, which the rig does not decode");
        lack(why, packets)
    });
    let refused = (!refused.is_empty()).then(|| {
        let sources: BTreeSet<u32> = refused.iter().map(|n| n.0).collect();
        let why = format!(
            "{} packet(s) of {} source(s) past the {} that an endpoint reads",
            refused.len(),
            sources.len(),
            limits.sources
        );
        lack(why, &refused)
    });
    let past = (tape.dropped > 0).then(|| {
        let why = format!(
            "{} packet(s) past what the rig keeps of one party, {} packets or {} minutes of audio",
            tape.dropped,
            limits.tape_packets,
            limits.pcm_samples / (60 * 8000)
        );
        lack(why, &past)
    });
    undecoded.chain(refused).chain(past).collect()
}

/// What `run`'s endpoint took, its sockets apart, and `tape` does not hold.
fn untaped(
    run: &LegRun,
    tape: &Tape,
    trace: &MediaTrace,
    runs: &[LegRun],
    limits: Limits,
) -> Untaped {
    let taped: BTreeSet<Numbered> = tape
        .packets
        .iter()
        .map(|packet| (packet.ssrc.get(), packet.seq.get(), packet.timestamp.get()))
        .collect();
    let sockets: BTreeMap<SocketAddr, Option<&str>> = run
        .hears_at(None)
        .into_iter()
        .flat_map(|(name, at)| {
            [at, SocketAddr::new(at.ip(), at.port().saturating_add(1))].map(|at| (at, name))
        })
        .collect();
    let mut sources: BTreeMap<Option<&str>, BTreeSet<u32>> = BTreeMap::new();
    let mut left = Untaped::default();
    for record in arrivals(trace, runs) {
        let (Some(socket), Some(ssrc)) = (sockets.get(&record.to), record.seen.ssrc()) else {
            continue;
        };
        let read = sources.entry(*socket).or_default();
        let is_refused = !read.contains(&ssrc.get()) && read.len() >= limits.sources;
        if !is_refused {
            read.insert(ssrc.get());
        }
        let (Some(rtp), Some(n)) = (record.seen.rtp(), numbered(record)) else { continue };
        let payload_type = rtp.payload_type.get();
        if is_refused {
            left.refused.push(n);
        } else if payload_type == EVENT_PAYLOAD_TYPE || taped.contains(&n) {
            continue;
        } else if Codec::of_payload_number(payload_type).is_none() {
            left.undecoded.entry(payload_type).or_default().push(n);
        } else if tape.dropped > 0 {
            left.past.push(n);
        }
    }
    left
}

#[cfg(test)]
#[path = "received_tests.rs"]
mod tests;
