//! What a stream's listener heard, placed on the stream's own media clock.
//!
//! A stream is taped where it played, a leg of its call has an endpoint to
//! hear it, and it is not opaque. Its file runs from its first packet sent
//! to its last: a G.711 packet ends past its samples, any other (a
//! telephone event) at its timestamp, the trace keeping no event's
//! duration, so that a closing event's own length is not in the file. Each
//! packet its listener's tape holds is placed at its timestamp less the
//! first packet's, and every other sample is silence, an event's span
//! included, so that a cut at the start and every loss are heard as such.
//!
//! Only what the stream's own player sent is placed: a taped packet is used
//! where its source, sequence number and timestamp are a packet the stream
//! sent (the matching of [`super::figures`]) and the cell's trace shows the
//! listener taking it, every copy with the payload that packet was sent
//! with. The system's own sources, anything it renumbered or rewrote, are
//! never placed. The payload is compared by its 64-bit FNV-1a hash, which
//! resists no forgery: a relay crafting a colliding payload on purpose is
//! outside what this holds, and a payload type changed alone has the
//! player's own octets decoded with the other law. Pure.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

use media_harness::player::Codec;
use rtp_trace::{MediaRecord, MediaTrace, PayloadHash};

use super::director::LegRun;
use super::figures::{numbered, sent_records, Figures, Numbered};
use super::fold::Start;

/// The timestamps a packet may stand after the stream's first: half the
/// 32-bit clock; one further on is before it (RFC 3550 §5.1).
const AHEAD: u32 = 1 << 31;

/// A stream whose listener's hearing can be placed.
pub struct Taped<'t> {
    /// Its place in the figures' streams.
    pub at: usize,
    /// The records of the packets it sent, in send order.
    pub(crate) sent: Vec<&'t MediaRecord>,
    /// The endpoint that heard it, where one did.
    listener: Option<&'t LegRun>,
}

/// The streams of `figures` that are taped: played, listened, not opaque,
/// and that sent a G.711 packet; each with what `trace` shows it sent among
/// `runs` and its listener.
pub fn taped<'t>(figures: &Figures, trace: &'t MediaTrace, runs: &'t [LegRun]) -> Vec<Taped<'t>> {
    let run_of = |leg: &str| runs.iter().find(|run| run.plan.leg == leg);
    figures
        .streams
        .iter()
        .enumerate()
        .filter(|(_, s)| s.played && s.listened && !s.opaque)
        .filter_map(|(at, s)| {
            let run = run_of(&s.from_leg)?;
            let played =
                |start: &Start| matches!(start, Start::Played { index, .. } if *index == s.stream);
            let nth = run.starts.iter().position(played)?;
            let sent = sent_records(trace, run).into_iter().nth(nth)?;
            let listener = s.to_leg.as_deref().and_then(run_of);
            Some(Taped { at, sent, listener })
        })
        .filter(|taped| taped.sent.iter().any(|record| audio_len(record).is_some()))
        .collect()
}

impl Taped<'_> {
    /// The samples from its first packet sent to the end of its last: a
    /// G.711 packet's past its samples, any other's at its timestamp.
    pub fn span(&self) -> u64 {
        let Some(origin) = self.origin() else { return 0 };
        self.sent
            .iter()
            .filter_map(|record| {
                let at = offset(origin, numbered(record)?.2)?;
                Some(at.saturating_add(audio_len(record).unwrap_or(0)))
            })
            .max()
            .unwrap_or(0)
    }

    /// What its listener heard of it, [`span`](Self::span) samples, each
    /// packet heard at its place and silence elsewhere; `trace` the cell's,
    /// which shows the payload of each copy its listener took.
    pub fn heard(&self, trace: &MediaTrace) -> Vec<i16> {
        let mut samples = vec![0i16; usize::try_from(self.span()).unwrap_or(0)];
        let (Some(origin), Some(listener)) = (self.origin(), self.listener) else { return samples };
        let mut sent: BTreeMap<Numbered, (u64, u64, PayloadHash)> = BTreeMap::new();
        for record in &self.sent {
            let (Some(n), Some(len)) = (numbered(record), audio_len(record)) else { continue };
            let Some(at) = offset(origin, n.2) else { continue };
            sent.entry(n).or_insert((at, len, record.seen.hash));
        }
        let mut faithful: BTreeMap<Numbered, bool> = BTreeMap::new();
        let hearing: BTreeSet<SocketAddr> =
            listener.hears_at(None).into_iter().map(|(_, at)| at).collect();
        for record in trace.records().iter().filter(|record| hearing.contains(&record.to)) {
            let Some(n) = numbered(record) else { continue };
            let Some((_, _, sent_hash)) = sent.get(&n) else { continue };
            let same = *sent_hash == record.seen.hash;
            faithful.entry(n).and_modify(|all| *all = *all && same).or_insert(same);
        }
        for packet in &listener.tape_on(None).packets {
            let n = (packet.ssrc.get(), packet.seq.get(), packet.timestamp.get());
            let Some(&(at, len, _)) = sent.get(&n) else { continue };
            if faithful.get(&n) != Some(&true) {
                continue;
            }
            let start = usize::try_from(at).unwrap_or(usize::MAX);
            let len = usize::try_from(len).unwrap_or(0);
            let slots = samples.iter_mut().skip(start).take(len);
            for (slot, sample) in slots.zip(&packet.samples) {
                *slot = *sample;
            }
        }
        samples
    }

    /// The timestamp of its first packet sent.
    fn origin(&self) -> Option<u32> {
        self.sent.first().and_then(|record| numbered(record)).map(|n| n.2)
    }
}

/// The samples of `record`'s payload where it is G.711 audio.
fn audio_len(record: &MediaRecord) -> Option<u64> {
    let rtp = record.seen.rtp()?;
    Codec::of_payload_number(rtp.payload_type.get())?;
    Some(u64::from(rtp.payload_len))
}

/// The samples `timestamp` stands after `origin`; `None` before it.
fn offset(origin: u32, timestamp: u32) -> Option<u64> {
    let ahead = timestamp.wrapping_sub(origin);
    (ahead < AHEAD).then_some(u64::from(ahead))
}

#[cfg(test)]
#[path = "tape_tests.rs"]
mod tests;
