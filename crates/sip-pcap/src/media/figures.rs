//! The figures of one stream the flows document carries: its intervals,
//! its timestamp step, its numbering and its RTCP, read from its records
//! and their capture instants.

use std::collections::BTreeMap;

use rtp_trace::{MediaRecord, Packet, RtpFields};
use rtp_wire::{Arrival, PayloadType, SeqLimits, SeqTracker};

use crate::doc::{IntervalsJson, RtcpJson, SequenceJson};

/// The figures over `intervals`, nearest rank; `None` when empty.
pub(super) fn intervals(mut intervals: Vec<u64>) -> Option<IntervalsJson> {
    intervals.sort_unstable();
    let rank = |percent: usize| -> Option<u64> {
        let n = intervals.len();
        let at = n.checked_mul(percent)?.div_ceil(100).checked_sub(1)?;
        intervals.get(at).copied()
    };
    Some(IntervalsJson {
        p10: rank(10)?,
        p50: rank(50)?,
        p90: rank(90)?,
        p99: rank(99)?,
        max: intervals.last().copied()?,
    })
}

/// The time between each two consecutive instants of `at_us`.
pub(super) fn deltas(at_us: &[u64]) -> Vec<u64> {
    at_us.iter().zip(at_us.iter().skip(1)).map(|(a, b)| b.saturating_sub(*a)).collect()
}

/// The commonest timestamp step between two consecutive packets of `rtp`
/// that both carry `payload_type`, the smallest of equally common ones; a
/// step of 0 (a packet sent again) is no step.
pub(super) fn timestamp_step(rtp: &[&RtpFields], payload_type: PayloadType) -> Option<u32> {
    let mut steps: BTreeMap<u32, u64> = BTreeMap::new();
    for (a, b) in rtp.iter().zip(rtp.iter().skip(1)) {
        if a.payload_type != payload_type || b.payload_type != payload_type {
            continue;
        }
        let step = b.timestamp.get().wrapping_sub(a.timestamp.get());
        if step != 0 {
            let n = steps.entry(step).or_default();
            *n = n.saturating_add(1);
        }
    }
    let most = steps.values().copied().max()?;
    steps.into_iter().find(|(_, n)| *n == most).map(|(step, _)| step)
}

/// The numbering of `rtp`, in capture order, by `rtp-wire`'s tracker: a
/// jump past RFC 3550 appendix A.1's limits that the next number confirms
/// is a restart, and each numbering counts its own loss (appendix A.3:
/// expected less received, never below 0); reordered the packets behind
/// the highest.
pub(super) fn sequence(rtp: &[&RtpFields]) -> SequenceJson {
    let mut numbers = rtp.iter().map(|r| r.seq);
    let Some(first) = numbers.next() else { return SequenceJson { lost: 0, reordered: 0 } };
    let mut tracker = SeqTracker::start(first, SeqLimits::RFC_3550);
    let (mut lost, mut reordered) = (0u64, 0u64);
    for seq in numbers {
        let numbering = tracker;
        match tracker.observe(seq) {
            Arrival::Reordered { .. } => reordered = reordered.saturating_add(1),
            Arrival::Restart { .. } => lost = lost.saturating_add(lost_in(&numbering)),
            Arrival::InOrder { .. } | Arrival::Duplicate { .. } | Arrival::Jump => {}
        }
    }
    SequenceJson { lost: lost.saturating_add(lost_in(&tracker)), reordered }
}

/// The packets `numbering` expected and did not receive, never below 0.
fn lost_in(numbering: &SeqTracker) -> u64 {
    numbering.expected().saturating_sub(numbering.received())
}

/// The figures of `compounds`, RTCP records with their capture instants;
/// `None` when there is none.
pub(super) fn rtcp(compounds: &[(&MediaRecord, u64)]) -> Option<RtcpJson> {
    if compounds.is_empty() {
        return None;
    }
    let mut types: Vec<u8> = Vec::new();
    for (record, _) in compounds {
        if let Packet::Rtcp(fields) = record.seen.packet {
            types.extend(fields.types.shared_port_types());
        }
    }
    types.sort_unstable();
    types.dedup();
    let at_us: Vec<u64> = compounds.iter().map(|(_, at)| *at).collect();
    let packets = u64::try_from(compounds.len()).unwrap_or(u64::MAX);
    Some(RtcpJson { packets, types, interval_us_p50: intervals(deltas(&at_us)).map(|i| i.p50) })
}

#[cfg(test)]
mod tests;
