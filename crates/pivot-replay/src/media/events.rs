//! The telephone events of a cell's media. An event a stream sent is the
//! run of its packets of the events' payload type that share one RTP
//! timestamp, the event's start (RFC 4733 §2.3.1); its digit is the one the
//! stream's own script played, never read off a packet: the trace keeps no
//! payload. An event a leg's endpoint heard is its listener's own report;
//! its digit is stated only where its source is one an endpoint of the cell
//! sent, the rig's own. Pure.

use std::collections::BTreeSet;

use media_harness::player::HeardEvent;
use serde::{Deserialize, Serialize};

use super::figures::Numbered;

/// One telephone event a stream sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SentEvent {
    /// Its first packet sent, in ms after the stream's due instant.
    pub after_due_ms: u64,
    /// Its packets sent, and those of them its listener heard.
    pub packets: u64,
    pub heard_packets: u64,
    /// The digit its script played (RFC 4733 §3.2); absent where the
    /// events sent do not pair one to one with those the script played.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digit: Option<u8>,
}

/// One telephone event a leg's endpoint heard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeardEventFigures {
    /// Its code as heard; absent where its source is none an endpoint of
    /// the cell sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digit: Option<u8>,
    /// Whether a packet with its end bit arrived.
    pub ended: bool,
}

/// A packet a stream sent: the instant it left, its numbering, its payload
/// type.
pub(crate) type SentPacket = (u64, Numbered, u8);

/// The events among `packets` (in send order) of payload type `event_type`,
/// each a run of one RTP timestamp, in the order they began: their instants
/// after `due_ms`, their packets and those `heard` takes; the n-th the n-th
/// of `digits` where there are as many events as digits.
pub(crate) fn sent_events(
    packets: &[SentPacket],
    event_type: u8,
    digits: &[u8],
    due_ms: u64,
    heard: impl Fn(u64, &Numbered) -> bool,
) -> Vec<SentEvent> {
    let mut runs: Vec<(u32, SentEvent)> = Vec::new();
    for (at_ms, numbered, _) in packets.iter().filter(|(_, _, pt)| *pt == event_type) {
        let timestamp = numbered.2;
        let heard_now = u64::from(heard(*at_ms, numbered));
        match runs.last_mut() {
            Some((started, event)) if *started == timestamp => {
                event.packets = event.packets.saturating_add(1);
                event.heard_packets = event.heard_packets.saturating_add(heard_now);
            }
            Some(_) | None => runs.push((
                timestamp,
                SentEvent {
                    after_due_ms: at_ms.saturating_sub(due_ms),
                    packets: 1,
                    heard_packets: heard_now,
                    digit: None,
                },
            )),
        }
    }
    let paired = runs.len() == digits.len();
    runs.into_iter()
        .enumerate()
        .map(|(rank, (_, event))| SentEvent {
            digit: if paired { digits.get(rank).copied() } else { None },
            ..event
        })
        .collect()
}

/// The payload types of `packets`, in the order each was first sent.
pub(crate) fn payload_types(packets: &[SentPacket]) -> Vec<u8> {
    let mut types: Vec<u8> = Vec::new();
    for (_, _, pt) in packets {
        if !types.contains(pt) {
            types.push(*pt);
        }
    }
    types
}

/// `heard` as the figures state it, each digit kept only where its source
/// is among `sent_ssrcs`.
pub(crate) fn heard_events(
    heard: &[HeardEvent],
    sent_ssrcs: &BTreeSet<u32>,
) -> Vec<HeardEventFigures> {
    heard
        .iter()
        .map(|event| HeardEventFigures {
            digit: sent_ssrcs.contains(&event.ssrc.get()).then_some(event.event),
            ended: event.ended,
        })
        .collect()
}

#[cfg(test)]
#[path = "events_tests.rs"]
mod tests;
