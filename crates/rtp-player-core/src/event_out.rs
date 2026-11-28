//! The packets of one telephone event, in sending order, each with its
//! deadline (RFC 4733 §2.5.1).
//!
//! An event is sent as segments of at most 65535 ticks, the most its
//! duration field states (§2.5.1.3); each segment's timestamp is its start,
//! the previous segment's end. A packet states how long its segment lasted
//! at the packet's deadline (§2.3.5): the updates go one packet time apart,
//! the first one packet time after the start, and the final at the
//! segment's end, sent three times a packet time apart (§2.5.1.4). The M bit
//! is set on the event's first packet only, the E bit on the three finals of
//! its last segment.

use rtp_wire::TelephoneEvent;

use crate::script::ToneEvent;

/// The longest segment, the largest duration the 16-bit field states.
const SEGMENT_MAX: u32 = 0xffff;

/// The times each segment's final packet is sent.
const FINAL_SENDS: u8 = 3;

/// One packet of an event: its block, its M bit, the tick its segment
/// starts at, which its timestamp states, and the tick it is due at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EventPacket {
    pub(crate) block: TelephoneEvent,
    pub(crate) marker: bool,
    pub(crate) segment_tick: u64,
    pub(crate) due: u64,
}

/// An event being sent, `ticks` long: its segment, the largest duration
/// that segment stated, the finals it sent once its final is reached, the
/// next update's deadline, whether its M bit went out, and whether it was
/// cut.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EventOut {
    event: u8,
    volume: u8,
    ticks: u32,
    start_tick: u64,
    step: u32,
    segment: u32,
    stated: u32,
    finals: Option<u8>,
    next_due: u64,
    marker_sent: bool,
    cut: bool,
}

impl EventOut {
    /// The event `tone` starting at tick `start_tick`, an update every
    /// `step` ticks, at least one.
    pub(crate) fn start(tone: ToneEvent, start_tick: u64, step: u32) -> Self {
        let step = step.max(1);
        Self {
            event: tone.event(),
            volume: tone.volume(),
            ticks: tone.ticks(),
            start_tick,
            step,
            segment: 0,
            stated: 0,
            finals: None,
            next_due: start_tick.saturating_add(u64::from(step)),
            marker_sent: false,
            cut: false,
        }
    }

    /// The tick the next packet is due at, never before the packet before
    /// it; `None` once every packet was sent.
    pub(crate) fn due(&self) -> Option<u64> {
        let (length, _) = self.current()?;
        if self.finals.is_some() {
            return Some(self.next_due);
        }
        let segment_end = self.segment_start().saturating_add(u64::from(length));
        Some(self.next_due.min(segment_end).max(self.last_due()))
    }

    /// The next packet, or `None` once the last final was sent.
    pub(crate) fn next(&mut self) -> Option<EventPacket> {
        let (length, last_segment) = self.current()?;
        let due = self.due()?;
        let segment_tick = self.segment_start();
        let stated = match self.finals {
            Some(_) => length,
            None => u32::try_from(due.saturating_sub(segment_tick)).unwrap_or(u32::MAX).min(length),
        };
        let is_final = stated >= length;
        let block = TelephoneEvent {
            event: self.event,
            end: is_final && last_segment,
            volume: self.volume,
            duration: u16::try_from(stated).unwrap_or(u16::MAX),
        };
        let marker = !self.marker_sent;
        self.marker_sent = true;
        self.stated = stated;
        self.next_due = due.saturating_add(u64::from(self.step));
        if is_final {
            self.final_sent();
        }
        Some(EventPacket { block, marker, segment_tick, due })
    }

    /// End the event at tick `now_tick`: its next packets are three finals
    /// with the E bit, the first due at once (RFC 4733 §2.5.1.2, §2.5.1.4),
    /// stating how long the event lasted by then, never less than a duration
    /// already sent. A segment that stated nothing yet ends the event at the
    /// end of the segment before it, whose final is sent again with the E
    /// bit; finals with the E bit go on as they were; a second cut changes
    /// nothing. False when nothing is left to send: the event sent nothing,
    /// and so has nothing to end, or it sent all.
    pub(crate) fn cut(&mut self, now_tick: u64) -> bool {
        let Some((length, last_segment)) = self.current() else {
            return false;
        };
        if self.cut {
            return true;
        }
        if !self.marker_sent {
            return false;
        }
        let done = self.segment.saturating_mul(SEGMENT_MAX);
        match self.finals {
            Some(_) if last_segment => {}
            Some(_) => self.end_at(done.saturating_add(length), now_tick),
            None if self.stated == 0 => {
                let Some(previous) = self.segment.checked_sub(1) else {
                    return false;
                };
                self.segment = previous;
                self.end_at(done, now_tick);
            }
            None => {
                let lasted = now_tick.saturating_sub(self.segment_start());
                let lasted = u32::try_from(lasted).unwrap_or(u32::MAX).min(length);
                self.end_at(done.saturating_add(lasted.max(self.stated)), now_tick);
            }
        }
        self.cut = true;
        true
    }

    /// Whether every packet was sent.
    pub(crate) fn finished(&self) -> bool {
        self.current().is_none()
    }

    /// The event shortened to `ticks`, its current segment the last one,
    /// whose three finals start at `now_tick`.
    fn end_at(&mut self, ticks: u32, now_tick: u64) {
        self.ticks = ticks;
        self.finals = Some(0);
        self.next_due = now_tick.max(self.last_due());
    }

    /// The current segment's length and whether it is the event's last;
    /// `None` once every packet was sent.
    fn current(&self) -> Option<(u32, bool)> {
        let done = self.segment.saturating_mul(SEGMENT_MAX);
        let left = self.ticks.checked_sub(done).filter(|left| *left > 0)?;
        Some((left.min(SEGMENT_MAX), left <= SEGMENT_MAX))
    }

    fn segment_start(&self) -> u64 {
        self.start_tick.saturating_add(u64::from(self.segment.saturating_mul(SEGMENT_MAX)))
    }

    /// The tick the packet before was due at, the event's start before its
    /// first.
    fn last_due(&self) -> u64 {
        self.next_due.saturating_sub(u64::from(self.step))
    }

    fn final_sent(&mut self) {
        let sent = self.finals.unwrap_or(0).saturating_add(1);
        if sent < FINAL_SENDS {
            self.finals = Some(sent);
            return;
        }
        self.segment = self.segment.saturating_add(1);
        self.stated = 0;
        self.finals = None;
    }
}
