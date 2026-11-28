//! The rules inside one RTP flow (source, destination, SSRC): its sequence
//! numbers, its timestamps against its send instants, its markers, and its
//! telephone events.

use std::collections::BTreeSet;
use std::net::SocketAddr;

use rtp_trace::{Flow, MediaRecord, PayloadHash, RtpFields};
use rtp_wire::{Arrival, Seq, SeqLimits, SeqTracker, Ssrc, Timestamp};

use crate::finding::Findings;
use crate::formats::{Format, Formats};
use crate::rule::Kind;
use crate::tolerance::Tolerance;

/// The duration field's largest value: a longer event goes on in a segment
/// whose timestamp is this many ticks later (RFC 4733 §2.5.1.3).
const SEGMENT_TICKS: u32 = 0xffff;

/// The times RFC 4733 §2.5.1.4 asks an event's final packet to be sent.
const FINAL_SENDS: u32 = 3;

/// The sequence numbers, each with its SSRC, of the RTP packets the trace
/// recorded lost or refused: what explains a gap on a later hop.
pub(crate) type Losses = BTreeSet<(Ssrc, u16)>;

/// What a flow's checks read of a check: its formats, tolerance and the
/// losses recorded so far.
pub(crate) struct Context<'a> {
    pub formats: &'a Formats,
    pub tolerance: Tolerance,
    pub losses: &'a Losses,
}

/// An audio packet of the flow, as the next one is compared with it.
#[derive(Debug, Clone, Copy)]
struct Sample {
    seq: Seq,
    timestamp: Timestamp,
    at_ms: u64,
    clock_rate: Option<u32>,
}

/// The packets of one telephone event so far: its timestamp, and how many
/// times in a row its latest payload was sent.
#[derive(Debug, Clone, Copy)]
struct EventRun {
    timestamp: Timestamp,
    latest: PayloadHash,
    sends: u32,
    last_stamp: u64,
    last_ms: u64,
}

/// The state of one flow between its packets.
#[derive(Debug, Clone)]
pub(crate) struct FlowState {
    tracker: SeqTracker,
    packets: u64,
    previous_was_event: bool,
    audio: Option<Sample>,
    step: Option<i64>,
    event: Option<EventRun>,
}

impl FlowState {
    /// A flow whose first packet is `rtp`.
    pub(crate) fn starting(rtp: &RtpFields) -> Self {
        Self {
            tracker: SeqTracker::start(rtp.seq, SeqLimits::RFC_3550),
            packets: 0,
            previous_was_event: false,
            audio: None,
            step: None,
            event: None,
        }
    }

    /// The flow's packets so far.
    pub(crate) const fn packets(&self) -> u64 {
        self.packets
    }

    /// The flow's next packet `rtp`, of `record`, checked.
    pub(crate) fn feed(
        &mut self,
        record: &MediaRecord,
        rtp: &RtpFields,
        cx: &Context<'_>,
        findings: &mut Findings,
    ) {
        let first = self.packets == 0;
        self.packets = self.packets.saturating_add(1);
        let in_order = first || self.sequence(record, rtp, cx.losses, findings);
        let format = cx.formats.of(rtp.payload_type);
        if format.is_some_and(|f| f.telephone_event) {
            self.event(record, rtp, findings);
            self.previous_was_event = true;
            return;
        }
        let sample = Sample {
            seq: rtp.seq,
            timestamp: rtp.timestamp,
            at_ms: record.at_ms,
            clock_rate: format.map(|f: Format| f.clock_rate),
        };
        if !in_order {
            return;
        }
        if let (Some(before), false) = (self.audio, first) {
            timing(record, before, sample, cx.tolerance, findings);
            self.marker(record, rtp, before, findings);
        }
        self.audio = Some(sample);
        self.previous_was_event = false;
    }

    /// The end of `flow`: its last event's final packet counted.
    pub(crate) fn close(&mut self, flow: &Flow, findings: &mut Findings) {
        if let Some(run) = self.event.take() {
            final_sends(run, (flow.from, flow.to, Some(flow.ssrc)), findings);
        }
    }

    /// Rule 1 on `rtp`: whether it is in order.
    fn sequence(
        &mut self,
        record: &MediaRecord,
        rtp: &RtpFields,
        losses: &Losses,
        findings: &mut Findings,
    ) -> bool {
        let highest = self.tracker.highest().seq();
        let seq = rtp.seq.get();
        let after = || format!("sequence {seq} after {}", highest.get());
        match self.tracker.observe(rtp.seq) {
            Arrival::InOrder { skipped: 0, .. } => true,
            Arrival::InOrder { skipped, .. } => {
                let kind = if explained(highest, skipped, rtp.ssrc, losses) {
                    Kind::SequenceLoss
                } else {
                    Kind::SequenceGap
                };
                findings.note(kind, record, after);
                true
            }
            Arrival::Duplicate { .. } => {
                findings.note(Kind::SequenceDuplicate, record, || format!("sequence {seq} again"));
                false
            }
            Arrival::Reordered { .. } => {
                findings.note(Kind::SequenceReordered, record, after);
                false
            }
            Arrival::Jump => {
                findings.note(Kind::SequenceJump, record, after);
                false
            }
            Arrival::Restart { .. } => false,
        }
    }

    /// Rule 3 on `rtp`, an audio packet in order after `before`: a
    /// talkspurt starts after an event, or where the timestamp advanced
    /// more than one packet's step per sequence number. The step is learned
    /// from two packets in a row with no marker between them.
    fn marker(
        &mut self,
        record: &MediaRecord,
        rtp: &RtpFields,
        before: Sample,
        findings: &mut Findings,
    ) {
        let numbers = i64::from(before.seq.distance(rtp.seq));
        let advanced = i64::from(before.timestamp.distance(rtp.timestamp));
        let silence = self.step.map(|step| advanced > numbers.saturating_mul(step));
        let starts = self.previous_was_event || silence == Some(true);
        let seq = rtp.seq.get();
        if starts && !rtp.marker {
            findings.note(Kind::MarkerMissing, record, || {
                format!("sequence {seq} starts a talkspurt without the marker")
            });
        } else if !starts && rtp.marker && silence.is_some() {
            findings.note(Kind::MarkerInTalkspurt, record, || {
                format!("marker on sequence {seq}, {advanced} ticks after the packet before")
            });
        }
        if numbers == 1 && !self.previous_was_event && !rtp.marker && advanced > 0 {
            self.step = Some(advanced);
        }
    }

    /// Rule 6 on `rtp`, a telephone-event packet.
    fn event(&mut self, record: &MediaRecord, rtp: &RtpFields, findings: &mut Findings) {
        let hash = record.seen.hash;
        let at = rtp.timestamp.get();
        match self.event {
            Some(ref mut run) if run.timestamp == rtp.timestamp => {
                if rtp.marker {
                    findings.note(Kind::EventMarkerRepeated, record, || {
                        format!("marker on a later packet of the event at timestamp {at}")
                    });
                }
                run.sends = if run.latest == hash { run.sends.saturating_add(1) } else { 1 };
                run.latest = hash;
                run.last_stamp = record.stamp;
                run.last_ms = record.at_ms;
                return;
            }
            _ => {}
        }
        let earlier = self.event.take();
        if let Some(run) = earlier {
            final_sends(run, (record.from, record.to, Some(rtp.ssrc)), findings);
        }
        let segment =
            earlier.is_some_and(|run| run.timestamp.advanced_by(SEGMENT_TICKS) == rtp.timestamp);
        if segment && rtp.marker {
            findings.note(Kind::EventMarkerRepeated, record, || {
                format!("marker on the segment at timestamp {at} of a longer event")
            });
        } else if !segment && !rtp.marker {
            findings.note(Kind::EventMarkerMissing, record, || {
                format!("the event at timestamp {at} begins without the marker")
            });
        }
        self.event = Some(EventRun {
            timestamp: rtp.timestamp,
            latest: hash,
            sends: 1,
            last_stamp: record.stamp,
            last_ms: record.at_ms,
        });
    }
}

/// The final packet of the event `run` counted, on `flow`.
fn final_sends(
    run: EventRun,
    flow: (SocketAddr, SocketAddr, Option<Ssrc>),
    findings: &mut Findings,
) {
    if run.sends >= FINAL_SENDS {
        return;
    }
    let (at, sends) = (run.timestamp.get(), run.sends);
    findings.note_on(Kind::EventFinalNotRepeated, run.last_stamp, run.last_ms, flow, || {
        format!("the final packet of the event at timestamp {at} sent {sends} time(s)")
    });
}

/// Rule 2: the timestamp step from `before` to `now` against the time
/// between their sends, at their clock rate. A trace's instants are whole
/// milliseconds, so a step less than a millisecond's ticks past the
/// tolerance is within it.
fn timing(
    record: &MediaRecord,
    before: Sample,
    now: Sample,
    tolerance: Tolerance,
    findings: &mut Findings,
) {
    let (Some(rate), true) = (now.clock_rate, before.clock_rate == now.clock_rate) else {
        return;
    };
    let elapsed_ms = now.at_ms.saturating_sub(before.at_ms);
    let step = i64::from(before.timestamp.distance(now.timestamp));
    let expected = i128::from(elapsed_ms).saturating_mul(i128::from(rate));
    let off = i128::from(step).saturating_mul(1000).saturating_sub(expected).saturating_abs();
    let slack =
        i128::from(tolerance.interval_ms.saturating_add(1)).saturating_mul(i128::from(rate));
    if off >= slack {
        let ticks = expected.checked_div(1000).unwrap_or_default();
        findings.note(Kind::TimestampStep, record, || {
            format!("timestamp step {step} over {elapsed_ms} ms at {rate} Hz, {ticks} expected")
        });
    }
}

/// Whether every one of the `skipped` numbers after `highest` was recorded
/// lost or refused for `ssrc`.
fn explained(highest: Seq, skipped: u16, ssrc: Ssrc, losses: &Losses) -> bool {
    let (first, last) = (highest.advanced_by(1).get(), highest.advanced_by(skipped).get());
    let recorded = |from: u16, to: u16| losses.range((ssrc, from)..=(ssrc, to)).count();
    let found = if first <= last {
        recorded(first, last)
    } else {
        recorded(first, u16::MAX).saturating_add(recorded(0, last))
    };
    found == usize::from(skipped)
}
