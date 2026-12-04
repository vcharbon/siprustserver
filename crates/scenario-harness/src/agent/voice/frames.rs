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
use rtp_wire::{Seq, Ssrc, Timestamp};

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
/// `cut_ms` when there is one: their time, each frame counted once per SSRC,
/// sequence number and RTP timestamp (RFC 3550 §5.1), so a repeat counts
/// once and a frame numbered again after the sequence number wraps counts
/// anew.
pub(super) fn heard(
    trace: &MediaTrace,
    to: SocketAddr,
    from_stamp: u64,
    until_stamp: Option<u64>,
    cut_ms: Option<u64>,
) -> Duration {
    frames(taken(trace, to, from_stamp, until_stamp, cut_ms).len())
}

/// The frames [`heard`] counts, each by its SSRC, sequence number and RTP
/// timestamp.
fn taken(
    trace: &MediaTrace,
    to: SocketAddr,
    from_stamp: u64,
    until_stamp: Option<u64>,
    cut_ms: Option<u64>,
) -> HashSet<Frame> {
    let mut once = HashSet::new();
    for record in trace.records().iter().filter(|r| r.to == to) {
        let Fate::Delivered { stamp, at_ms } = record.fate else { continue };
        let Some(rtp) = audio(record) else { continue };
        let within = stamp > from_stamp && until_stamp.is_none_or(|until| stamp <= until);
        if within && cut_ms.is_none_or(|cut| at_ms <= cut) {
            once.insert(frame(rtp));
        }
    }
    once
}

/// An audio frame as a listener tells it from another: its SSRC, sequence
/// number and RTP timestamp (RFC 3550 §5.1).
type Frame = (Ssrc, Seq, Timestamp);

/// The frame `rtp` carries.
fn frame(rtp: &RtpFields) -> Frame {
    (rtp.ssrc, rtp.seq, rtp.timestamp)
}

/// What a speaker sends: its bind, the spans it said a clip over, the clip
/// it is judged on, and the instant past which nothing it sent counts.
pub(super) struct Sending<'a> {
    pub(super) from: SocketAddr,
    pub(super) spans: &'a [Said],
    pub(super) clip: ClipName,
    pub(super) cut_ms: Option<u64>,
}

/// Where a listener takes frames: its bind, the stamps its call runs over,
/// and the instant past which nothing it took counts.
pub(super) struct Taking {
    pub(super) to: SocketAddr,
    pub(super) from_stamp: u64,
    pub(super) until_stamp: Option<u64>,
    pub(super) cut_ms: Option<u64>,
}

/// The frames of its clip a speaker sent, in the order it sent them, as
/// its listener took them: the time of those before the first it took (the
/// cut at the start), and of the longest run after it that it never took
/// (the longest silence a loss made). All is cut when it took none; `None`
/// when it took frames but none of those, a path that renumbers them.
pub(super) fn order(
    trace: &MediaTrace,
    sending: &Sending<'_>,
    taking: &Taking,
) -> Option<(Duration, Duration)> {
    let Taking { to, from_stamp, until_stamp, cut_ms } = *taking;
    let took = taken(trace, to, from_stamp, until_stamp, cut_ms);
    let own = |stamp: u64| sending.spans.iter().any(|s| s.clip == sending.clip && s.holds(stamp));
    let sent = trace.records().iter().filter(|r| r.from == sending.from);
    let sent = sent.filter(|r| sending.cut_ms.is_none_or(|cut| r.at_ms <= cut) && own(r.stamp));
    let mut before_first = 0usize;
    let (mut run, mut longest) = (0usize, 0usize);
    let mut first_taken = false;
    for rtp in sent.filter_map(audio) {
        let took_it = took.contains(&frame(rtp));
        first_taken |= took_it;
        if !first_taken {
            before_first = before_first.saturating_add(1);
        } else if took_it {
            run = 0;
        } else {
            run = run.saturating_add(1);
            longest = longest.max(run);
        }
    }
    (first_taken || took.is_empty()).then(|| (frames(before_first), frames(longest)))
}

#[cfg(test)]
mod tests {
    use rtp_trace::Seen;
    use rtp_wire::{PayloadType, RtpHeader, Seq, Ssrc, Timestamp};

    use super::*;

    /// The RTP timestamps of one full turn of a stream's sequence numbers:
    /// 65 536 frames of 160 samples.
    const SEQUENCE_TURN: u32 = 65_536 * 160;

    /// A PCMU frame of one SSRC numbered `seq` and stamped `timestamp`,
    /// sent at the trace's stamp `stamp` and delivered at the next.
    fn delivered(seq: u16, timestamp: u32, stamp: u64) -> MediaRecord {
        let header = RtpHeader {
            marker: false,
            payload_type: PayloadType::new(0).expect("PCMU is a payload type"),
            seq: Seq::new(seq),
            timestamp: Timestamp::new(timestamp),
            ssrc: Ssrc::new(0xa1),
            csrcs: &[],
            extension: None,
            padding: 0,
        };
        let mut datagram = [0u8; 172];
        let len = header.write(&[0xff; 160], &mut datagram).expect("a frame fits 172 octets");
        MediaRecord {
            stamp,
            at_ms: stamp,
            from: "192.0.2.1:16384".parse().expect("an address"),
            to: "192.0.2.2:16386".parse().expect("an address"),
            seen: Seen::of(&datagram[..len]),
            fate: Fate::Delivered { stamp: stamp.saturating_add(1), at_ms: stamp },
        }
    }

    #[test]
    fn a_frame_numbered_again_one_sequence_turn_later_counts_anew_and_a_repeat_once() {
        let trace = MediaTrace::new(vec![
            delivered(7, 7 * 160, 1),
            delivered(7, 7 * 160, 3),
            delivered(7, 7 * 160 + SEQUENCE_TURN, 5),
        ]);
        let to = "192.0.2.2:16386".parse().expect("an address");
        assert_eq!(heard(&trace, to, 0, None, None), PTIME * 2);
    }
}
