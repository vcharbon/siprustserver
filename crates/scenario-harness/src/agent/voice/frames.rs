//! What a voice said and what it heard, read off the run's media trace in
//! audio frames, a packet time each: the frames a speaker's bind sent over
//! each span it said a clip, and the frames a listener's bind took, each
//! counted once. A telephone event's packets are no audio frame.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::time::Duration;

use media_harness::player::{StreamConfig, PTIME};
use media_harness::ClipName;
use rtp_trace::{Fate, MediaRecord, MediaTrace, RtpFields};

use super::state::Said;

/// The RTP fields of `record` when it carries an audio frame.
fn audio(record: &MediaRecord) -> Option<&RtpFields> {
    let event = StreamConfig::default().event_payload_number;
    record.seen.rtp().filter(|rtp| rtp.payload_type.get() != event)
}

/// The time of `frames` audio frames.
fn frames(frames: usize) -> Duration {
    PTIME.saturating_mul(u32::try_from(frames).unwrap_or(u32::MAX))
}

/// How long the bind at `from` said each clip over `spans`, from the audio
/// frames it sent, sent by `cut_ms` when there is one, in the order the
/// clips were first said.
pub(super) fn said(
    trace: &MediaTrace,
    from: SocketAddr,
    spans: &[Said],
    cut_ms: Option<u64>,
) -> Vec<(ClipName, Duration)> {
    let mut counted: Vec<(ClipName, usize)> = Vec::new();
    let sent = trace.records().iter().filter(|r| r.from == from && audio(r).is_some());
    for record in sent.filter(|r| cut_ms.is_none_or(|cut| r.at_ms <= cut)) {
        let Some(span) = spans.iter().find(|s| s.holds(record.stamp)) else { continue };
        match counted.iter_mut().find(|(clip, _)| *clip == span.clip) {
            Some((_, n)) => *n = n.saturating_add(1),
            None => counted.push((span.clip, 1)),
        }
    }
    counted.into_iter().map(|(clip, n)| (clip, frames(n))).collect()
}

/// The audio frames delivered to the bind at `to` and stamped above
/// `from_stamp`, not above `until_stamp` when there is one, delivered by
/// `cut_ms` when there is one: their time, each frame counted once per SSRC
/// and sequence number, by which a receiver restores a stream's sequence
/// (RFC 3550 §5.1).
pub(super) fn heard(
    trace: &MediaTrace,
    to: SocketAddr,
    from_stamp: u64,
    until_stamp: Option<u64>,
    cut_ms: Option<u64>,
) -> Duration {
    let mut once = HashSet::new();
    for record in trace.records().iter().filter(|r| r.to == to) {
        let Fate::Delivered { stamp, at_ms } = record.fate else { continue };
        let Some(rtp) = audio(record) else { continue };
        let within = stamp > from_stamp && until_stamp.is_none_or(|until| stamp <= until);
        if within && cut_ms.is_none_or(|cut| at_ms <= cut) {
            once.insert((rtp.ssrc, rtp.seq));
        }
    }
    frames(once.len())
}
