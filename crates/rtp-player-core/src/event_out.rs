//! The packets of one telephone event, in sending order (RFC 4733 §2.5.1).
//!
//! An event is sent as segments of at most 65535 ticks, the most its
//! duration field states (§2.5.1.3); each segment's timestamp is its start,
//! the previous segment's end. A segment's updates report its duration so
//! far, one packet time more each, up to its whole length; its final packet
//! is sent three times (§2.5.1.4). The M bit is set on the event's first
//! packet only, the E bit on the three finals of its last segment.

use rtp_wire::TelephoneEvent;

use crate::script::ToneEvent;

/// The longest segment, the largest duration the 16-bit field states.
const SEGMENT_MAX: u32 = 0xffff;

/// The times each segment's final packet is sent.
const FINAL_SENDS: u8 = 3;

/// One packet of an event: its block, its M bit, and the tick its segment
/// starts at, which its timestamp states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EventPacket {
    pub(crate) block: TelephoneEvent,
    pub(crate) marker: bool,
    pub(crate) segment_tick: u64,
}

/// An event being sent, `ticks` long: where it stands in its segments and
/// updates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EventOut {
    event: u8,
    volume: u8,
    ticks: u32,
    start_tick: u64,
    step: u32,
    segment: u32,
    update: u32,
    finals_sent: u8,
}

impl EventOut {
    /// The event `tone` starting at tick `start_tick`, an update every
    /// `step` ticks, at least one.
    pub(crate) fn start(tone: ToneEvent, start_tick: u64, step: u32) -> Self {
        Self {
            event: tone.event(),
            volume: tone.volume(),
            ticks: tone.ticks(),
            start_tick,
            step: step.max(1),
            segment: 0,
            update: 1,
            finals_sent: 0,
        }
    }

    /// The next packet, or `None` once the last final was sent.
    pub(crate) fn next(&mut self) -> Option<EventPacket> {
        let done = self.segment.saturating_mul(SEGMENT_MAX);
        let left = self.ticks.checked_sub(done).filter(|left| *left > 0)?;
        let length = left.min(SEGMENT_MAX);
        let last_segment = left <= SEGMENT_MAX;
        let reported = self.update.saturating_mul(self.step);
        let is_final = reported >= length;
        let block = TelephoneEvent {
            event: self.event,
            end: is_final && last_segment,
            volume: self.volume,
            duration: u16::try_from(reported.min(length)).unwrap_or(u16::MAX),
        };
        let marker = self.segment == 0 && self.update == 1 && self.finals_sent == 0;
        let segment_tick = self.start_tick.saturating_add(u64::from(done));
        self.advance(is_final);
        Some(EventPacket { block, marker, segment_tick })
    }

    /// End the event at the duration it reported so far: its next packets
    /// are the three finals of that duration with the E bit (RFC 4733
    /// §2.5.1.2, §2.5.1.4). A segment that reported nothing yet ends the
    /// event at the end of the segment before it, whose final is sent again
    /// with the E bit. False when the event sent nothing, and so has nothing
    /// to end.
    pub(crate) fn cut(&mut self) -> bool {
        let done = self.segment.saturating_mul(SEGMENT_MAX);
        let left = self.ticks.saturating_sub(done);
        let length = left.min(SEGMENT_MAX);
        let reported = if self.finals_sent > 0 {
            length
        } else {
            self.update.saturating_sub(1).saturating_mul(self.step).min(length)
        };
        if reported > 0 {
            if left > SEGMENT_MAX {
                self.finals_sent = 0;
            }
            self.ticks = done.saturating_add(reported);
            self.update = reported.div_ceil(self.step);
            return true;
        }
        let Some(previous) = self.segment.checked_sub(1) else {
            return false;
        };
        self.segment = previous;
        self.ticks = done;
        self.update = SEGMENT_MAX.div_ceil(self.step);
        self.finals_sent = 0;
        true
    }

    /// Whether every packet was sent.
    pub(crate) fn finished(&self) -> bool {
        self.segment.saturating_mul(SEGMENT_MAX) >= self.ticks
    }

    fn advance(&mut self, is_final: bool) {
        if !is_final {
            self.update = self.update.saturating_add(1);
            return;
        }
        self.finals_sent = self.finals_sent.saturating_add(1);
        if self.finals_sent == FINAL_SENDS {
            self.segment = self.segment.saturating_add(1);
            self.update = 1;
            self.finals_sent = 0;
        }
    }
}
