//! The rules inside one RTP flow (source, destination, SSRC): its sequence
//! numbers, its timestamps against its send instants, its markers, and its
//! telephone events.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use rtp_trace::{Flow, MediaRecord, PayloadHash, RtpFields};
use rtp_wire::{Arrival, Seq, SeqLimits, SeqTracker, Ssrc, Timestamp};

use crate::finding::Findings;
use crate::formats::{Carried, Format, Formats};
use crate::losses::Losses;
use crate::pass_through::PassThrough;
use crate::rule::Kind;
use crate::tolerance::Tolerance;

/// The duration field's largest value: a longer event goes on in a segment
/// whose timestamp is this many ticks later (RFC 4733 §2.5.1.3).
const SEGMENT_TICKS: u32 = 0xffff;

/// The times RFC 4733 §2.5.1.4 asks an event's final packet to be sent.
const FINAL_SENDS: u32 = 3;

/// What a flow's checks read of a check: its formats, tolerance, the
/// losses recorded so far and, where the check measures what elements keep
/// ([`Purpose::Measure`](crate::Purpose::Measure)), the packets they hold.
pub(crate) struct Context<'a> {
    pub formats: &'a Formats,
    pub tolerance: Tolerance,
    pub losses: &'a Losses,
    pub held: Option<&'a PassThrough>,
    /// When the packet in of an element's faithful copy was sent to it.
    pub sent_ms: Option<u64>,
}

impl Context<'_> {
    /// Whether the `skipped` numbers after `highest` on `record`'s flow,
    /// of `ssrc`, are each recorded lost or refused, or, out of an
    /// element's port, each owed by the element and held by it.
    fn explains(&self, record: &MediaRecord, ssrc: Ssrc, highest: Seq, skipped: u16) -> bool {
        let numbers = (highest, skipped);
        let held = self.held.map(|p| p.held(ssrc, record.from, numbers)).unwrap_or_default();
        self.losses.explain(ssrc, numbers, &held)
    }
}

/// An audio packet of the flow, as the next one is compared with it.
#[derive(Debug, Clone, Copy)]
struct Sample {
    seq: Seq,
    timestamp: Timestamp,
    at_ms: u64,
    /// When the packet it is the faithful copy of was sent to the element.
    original_ms: Option<u64>,
    clock_rate: Option<u32>,
}

/// The packets of one telephone event so far: its timestamp, how many
/// times in a row its latest payload was sent, and whether a packet of
/// another payload came before them.
#[derive(Debug, Clone, Copy)]
struct EventRun {
    timestamp: Timestamp,
    latest: PayloadHash,
    sends: u32,
    earlier: bool,
    last_stamp: u64,
    last_ms: u64,
}

/// The state of one flow between its packets.
#[derive(Debug, Clone)]
pub(crate) struct FlowState {
    tracker: SeqTracker,
    packets: u64,
    /// Whether the packet before was silence: an event or comfort noise.
    after_silence: bool,
    /// The number the numbers missing just before the latest packet follow,
    /// and how many they are.
    gap_before: Option<(Seq, u16)>,
    audio: Option<Sample>,
    step: Option<i64>,
    event: Option<EventRun>,
    /// Per audio packet time, in microseconds, how many pairs of audio
    /// packets numbered in a row stated it: the timestamp step at their
    /// clock rate, a pair whose second packet opens a talkspurt left out.
    packet_times_us: BTreeMap<u64, u64>,
}

impl FlowState {
    /// A flow whose first packet is `rtp`.
    pub(crate) fn starting(rtp: &RtpFields) -> Self {
        Self {
            tracker: SeqTracker::start(rtp.seq, SeqLimits::RFC_3550),
            packets: 0,
            after_silence: false,
            gap_before: None,
            audio: None,
            step: None,
            event: None,
            packet_times_us: BTreeMap::new(),
        }
    }

    /// The flow's packets so far.
    pub(crate) const fn packets(&self) -> u64 {
        self.packets
    }

    /// The number the numbers its latest packet skipped follow, and how many
    /// they are.
    pub(crate) const fn skipped(&self) -> Option<(Seq, u16)> {
        self.gap_before
    }

    /// The flow's audio packet time: the one most of its pairs of audio
    /// packets numbered in a row state, the shorter of two as common, a
    /// pair opening a talkspurt left out (RFC 3551 §4.1); `None` before
    /// such a pair.
    pub(crate) fn packet_time(&self) -> Option<Duration> {
        let commonest = self.packet_times_us.iter().max_by(|a, b| a.1.cmp(b.1).then(b.0.cmp(a.0)));
        commonest.map(|(us, _)| Duration::from_micros(*us))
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
        let in_order = first || self.sequence(record, rtp, cx, findings);
        let format = cx.formats.of(rtp.payload_type);
        match format.map(|f| f.carried) {
            Some(Carried::TelephoneEvent) => {
                self.event(record, rtp, first, findings);
                self.after_silence = true;
                return;
            }
            Some(Carried::ComfortNoise) => {
                self.after_silence = true;
                return;
            }
            Some(Carried::Media) | None => {}
        }
        let sample = Sample {
            seq: rtp.seq,
            timestamp: rtp.timestamp,
            at_ms: record.at_ms,
            original_ms: cx.sent_ms,
            clock_rate: format.map(|f: Format| f.clock_rate),
        };
        if !in_order {
            return;
        }
        if let (Some(before), false) = (self.audio, first) {
            timing(record, before, sample, cx.tolerance, findings);
            self.marker(record, rtp, before, findings);
            if let Some(us) = packet_time_us(before, sample).filter(|_| !rtp.marker) {
                let pairs = self.packet_times_us.entry(us).or_default();
                *pairs = pairs.saturating_add(1);
            }
        }
        self.audio = Some(sample);
        self.after_silence = false;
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
        cx: &Context<'_>,
        findings: &mut Findings,
    ) -> bool {
        let highest = self.tracker.highest().seq();
        let seq = rtp.seq.get();
        let after = || format!("sequence {seq} after {}", highest.get());
        self.gap_before = None;
        match self.tracker.observe(rtp.seq) {
            Arrival::InOrder { skipped: 0, .. } => true,
            Arrival::InOrder { skipped, .. } => {
                let inherited = findings.inherits(Kind::SequenceGap, &after());
                let kind = if !inherited && cx.explains(record, rtp.ssrc, highest, skipped) {
                    Kind::SequenceLoss
                } else {
                    Kind::SequenceGap
                };
                findings.note(kind, record, after);
                self.gap_before = Some((highest, skipped));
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
    /// talkspurt starts after silence (an event, comfort noise), or where
    /// the timestamp advanced more than one packet's step per sequence
    /// number. The step is learned from two packets in a row, the second
    /// unmarked, else, while none is known, the least advance of two marked
    /// ones.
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
        let starts = self.after_silence || silence == Some(true);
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
        if numbers == 1 && !self.after_silence && advanced > 0 {
            self.step = match (rtp.marker, self.step) {
                (false, _) | (true, None) => Some(advanced),
                (true, Some(step)) => Some(step),
            };
        }
    }

    /// Rule 6 on `rtp`, a telephone-event packet, `first` of its flow. An
    /// event whose first packet the flow may not have seen (the flow starts
    /// with it, numbers are missing just before it) is noted, not judged.
    fn event(
        &mut self,
        record: &MediaRecord,
        rtp: &RtpFields,
        first: bool,
        findings: &mut Findings,
    ) {
        let hash = record.seen.hash;
        let at = rtp.timestamp.get();
        match self.event {
            Some(ref mut run) if run.timestamp == rtp.timestamp => {
                if rtp.marker {
                    findings.note(Kind::EventMarkerRepeated, record, || {
                        format!("marker on a later packet of the event at timestamp {at}")
                    });
                }
                if run.latest == hash {
                    run.sends = run.sends.saturating_add(1);
                } else {
                    run.sends = 1;
                    run.earlier = true;
                }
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
        } else if !segment && !rtp.marker && (first || self.gap_before.is_some()) {
            findings.note(Kind::EventStartUnseen, record, || {
                format!("the event at timestamp {at} is seen from a packet without the marker, its first perhaps unseen")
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
            earlier: false,
            last_stamp: record.stamp,
            last_ms: record.at_ms,
        });
    }
}

/// The final packet of the event `run` counted, on `flow`: the run of
/// equal payloads that ends it, and the packet before when there is one,
/// which may be the final packet's first send without the end bit (RFC
/// 4733 §2.5.1.4: a sender MAY set it on the retransmissions alone).
fn final_sends(
    run: EventRun,
    flow: (SocketAddr, SocketAddr, Option<Ssrc>),
    findings: &mut Findings,
) {
    if run.sends.saturating_add(u32::from(run.earlier)) >= FINAL_SENDS {
        return;
    }
    let (at, sends) = (run.timestamp.get(), run.sends);
    findings.note_on(Kind::EventFinalNotRepeated, run.last_stamp, run.last_ms, flow, || {
        format!("the final packet of the event at timestamp {at} sent {sends} time(s)")
    });
}

/// The packet time `now` states after `before`, in microseconds: its
/// timestamp step at their clock rate, where `now` is numbered right after
/// `before`, at the same clock rate, and steps forward.
fn packet_time_us(before: Sample, now: Sample) -> Option<u64> {
    let (Some(rate), true) = (now.clock_rate, before.clock_rate == now.clock_rate) else {
        return None;
    };
    let next = before.seq.distance(now.seq) == 1;
    let step = u64::try_from(before.timestamp.distance(now.timestamp)).ok().filter(|s| *s > 0);
    let micros = step?.saturating_mul(1_000_000).checked_div(u64::from(rate));
    micros.filter(|_| next)
}

/// Rule 2: the timestamp step from `before` to `now` against the time
/// between their sends, at their clock rate. A trace's instants are whole
/// milliseconds, so a step less than a millisecond's ticks past the
/// tolerance is within it. Two faithful copies as far apart, within the
/// same, as their packets in were step as their sender made them step.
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
    let sent_apart_ms = before.original_ms.zip(now.original_ms).map(|(a, b)| b.saturating_sub(a));
    let kept_apart =
        sent_apart_ms.is_some_and(|sent_ms| sent_ms.abs_diff(elapsed_ms) <= tolerance.interval_ms);
    if off >= slack && !kept_apart {
        let ticks = expected.checked_div(1000).unwrap_or_default();
        findings.note(Kind::TimestampStep, record, || {
            format!("timestamp step {step} over {elapsed_ms} ms at {rate} Hz, {ticks} expected")
        });
    }
}
