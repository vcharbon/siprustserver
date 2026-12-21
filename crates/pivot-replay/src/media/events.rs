//! The telephone events of a cell's media. An event a stream sent is the
//! run of its packets of the events' payload type that share one RTP
//! timestamp, the event's start (RFC 4733 §2.3.1); its digit is the one the
//! stream's own script planned for it, never read off a packet: the trace
//! keeps no payload. An event a leg's endpoint heard is its listener's own report,
//! held to the events sent, by source in `heard_events` (the packet model)
//! or in order on the leg in `heard_in_order` (the audio model), the one
//! place a code heard is read: what the figures keep is the script's digit,
//! or none. Pure.

use std::collections::BTreeMap;

use media_harness::player::HeardEvent;
use serde::{Deserialize, Serialize};

use super::figures::Numbered;
use super::script::Planned;

/// One telephone event a stream sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SentEvent {
    /// Its first packet sent, in ms after the stream's due instant.
    pub after_due_ms: u64,
    /// Its packets sent, and those of them its listener heard.
    pub packets: u64,
    pub heard_packets: u64,
    /// Its place among the events its script plays, and the digit planned for
    /// it (RFC 4733 §3.2); absent where it is none of them, or a further
    /// segment of one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nth: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digit: Option<u8>,
}

/// One telephone event a leg's endpoint heard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeardEventFigures {
    /// The digit of an event its source sent, where it heard that digit and
    /// no earlier event it heard answered that one; absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digit: Option<u8>,
    /// Whether a packet with its end bit arrived.
    pub ended: bool,
    /// Whether no event its source sent answers it: another code, one more
    /// heard than were sent, a source that sent no event with a digit, or a
    /// source no endpoint of the cell sent.
    #[serde(default, skip_serializing_if = "is_false")]
    pub unexpected: bool,
}

fn is_false(flag: &bool) -> bool {
    !*flag
}

/// The digits of the events each source of a cell's endpoints sent, in
/// send order: each sent event's that states one ([`SentEvent::digit`]).
pub(crate) type SentDigits = BTreeMap<u32, Vec<u8>>;

/// A packet a stream sent: the instant it left, its numbering, its payload
/// type.
pub(crate) type SentPacket = (u64, Numbered, u8);

/// The events among `packets` (in send order) of payload type `event_type`,
/// each a run of one RTP timestamp, in the order they began: their instants
/// after `due_ms`, their packets and those `heard` takes; each the one of
/// `planned` that starts as far after `first`, the timestamp the script
/// began at, or where that is not known the n-th the n-th, as many events as
/// planned. An event past 65535 ticks goes out in segments of new timestamps
/// (RFC 4733 §2.5.1.3), several events here, the first alone planned.
pub(crate) fn sent_events(
    packets: &[SentPacket],
    event_type: u8,
    (planned, first): (&[Planned], Option<u32>),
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
                    nth: None,
                    digit: None,
                },
            )),
        }
    }
    let paired = runs.len() == planned.len();
    runs.into_iter()
        .enumerate()
        .map(|(rank, (timestamp, event))| {
            let nth = match first {
                Some(first) => {
                    planned.iter().position(|p| p.after == timestamp.wrapping_sub(first))
                }
                None => paired.then_some(rank),
            };
            let digit = nth.and_then(|nth| planned.get(nth)).map(|planned| planned.digit);
            SentEvent { nth, digit, ..event }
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

/// One listener's `heard` as the figures state it, against the events
/// `sent`, one for one: an event heard takes the digit of the first event
/// its source sent with its code that no earlier event heard took, else no
/// digit and `unexpected`. The codes heard are dropped here, none copied
/// out.
pub(crate) fn heard_events(heard: &[HeardEvent], sent: &SentDigits) -> Vec<HeardEventFigures> {
    let mut left = sent.clone();
    heard.iter().map(|event| answered(event, left.get_mut(&event.ssrc.get()))).collect()
}

/// One listener's `heard` as the figures state it, against the digits of
/// the events `sent` toward its leg, in order, whatever their source: the
/// audio model's pairing, where a system may re-originate the events.
pub(crate) fn heard_in_order(heard: &[HeardEvent], sent: &[u8]) -> Vec<HeardEventFigures> {
    let mut left = sent.to_vec();
    heard.iter().map(|event| answered(event, Some(&mut left))).collect()
}

/// `event` answered by the first of `left` with its code, taken from it;
/// no digit and `unexpected` where none is.
fn answered(event: &HeardEvent, left: Option<&mut Vec<u8>>) -> HeardEventFigures {
    let digit = left.and_then(|digits| {
        let at = digits.iter().position(|digit| *digit == event.event)?;
        Some(digits.remove(at))
    });
    HeardEventFigures { digit, ended: event.ended, unexpected: digit.is_none() }
}

#[cfg(test)]
#[path = "events_tests.rs"]
mod tests;
