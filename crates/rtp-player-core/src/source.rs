//! What a listener holds of one SSRC: the sequence tracker, the counts, the
//! interarrival jitter (RFC 3550 appendix A.8), the last SR and the events
//! heard last, and the report block it gives (§6.4.1).
//!
//! An event block is entered in the source's latest event when it reports
//! that event's segment or the segment after it, in an earlier one of its
//! recent events when it bears that event's timestamp and code, and as a new
//! event otherwise. A block of an earlier event that ended is a report of an
//! event already played out: it is ignored (RFC 4733 §2.5.2.2).

use std::collections::VecDeque;
use std::time::Duration;

use rtp_wire::rtcp::{ReportBlock, SenderInfo};
use rtp_wire::{Seq, SeqLimits, SeqTracker, Ssrc, TelephoneEvent, Timestamp};

use crate::bits::low32;
use crate::clock::ticks_floor;
use crate::heard::{HeardEvent, HeardStream};

/// The duration a segment of a long event reaches before the next segment
/// starts (RFC 4733 §2.5.1.3).
const SEGMENT_MAX: u16 = u16::MAX;

/// The events a source remembers, its latest included: a late block is
/// matched against these.
const RECENT_EVENTS: usize = 4;

/// One event a source sent: its entry among the events heard, the segment
/// its last packet reported, and the ticks of its earlier segments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct OpenEvent {
    index: usize,
    segment_start: Timestamp,
    segment_duration: u16,
    before: u32,
}

/// Where one event block went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Entry {
    Kept,
    Stale,
    Dropped,
}

/// What the event blocks of one packet did to what was heard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct EventCounts {
    /// Blocks of a new event past the bound, not kept.
    pub(crate) dropped: u64,
    /// Blocks of an earlier event that ended, ignored.
    pub(crate) stale: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Source {
    tracker: Option<SeqTracker>,
    packets: u64,
    octets: u64,
    talkspurts: u64,
    transit: Option<i32>,
    jitter: u32,
    heard_since_report: bool,
    cname: Option<String>,
    sender: Option<(SenderInfo, Duration)>,
    said_goodbye: bool,
    recent_events: VecDeque<OpenEvent>,
}

impl Source {
    /// An RTP packet of this source, sequence number `seq`, `octets` of
    /// payload.
    pub(crate) fn rtp(&mut self, seq: Seq, octets: usize) {
        match &mut self.tracker {
            Some(tracker) => {
                tracker.observe(seq);
            }
            None => self.tracker = Some(SeqTracker::start(seq, SeqLimits::RFC_3550)),
        }
        self.packets = self.packets.saturating_add(1);
        self.octets = self.octets.saturating_add(u64::try_from(octets).unwrap_or(u64::MAX));
        self.heard_since_report = true;
    }

    /// An audio packet, the start of a talkspurt when `marker`.
    pub(crate) fn audio(&mut self, marker: bool) {
        if marker {
            self.talkspurts = self.talkspurts.saturating_add(1);
        }
    }

    /// A packet on the 8 kHz clock, audio or event, of timestamp `timestamp`
    /// read at `at`: the jitter estimate moves by its transit's change (RFC
    /// 3550 appendix A.8), the packets of an event, which share one
    /// timestamp, included (RFC 4733 §2.5.2.2).
    pub(crate) fn timed(&mut self, at: Duration, timestamp: Timestamp) {
        let arrival = low32(ticks_floor(at));
        let transit = arrival.wrapping_sub(timestamp.get()).cast_signed();
        if let Some(previous) = self.transit {
            let change = transit.wrapping_sub(previous).unsigned_abs();
            let decay = self.jitter.saturating_add(8) >> 4;
            self.jitter = self.jitter.saturating_add(change).saturating_sub(decay);
        }
        self.transit = Some(transit);
    }

    /// The event blocks of one packet of this source, timestamp
    /// `timestamp`, arrived at `at`, entered in `events`, at most `cap` of
    /// them.
    pub(crate) fn events(
        &mut self,
        (ssrc, at): (Ssrc, Duration),
        timestamp: Timestamp,
        blocks: impl Iterator<Item = TelephoneEvent>,
        events: &mut Vec<HeardEvent>,
        cap: usize,
    ) -> EventCounts {
        let mut counts = EventCounts::default();
        let mut start = timestamp;
        for block in blocks {
            match self.enter((ssrc, at), start, block, events, cap) {
                Entry::Kept => {}
                Entry::Stale => counts.stale = counts.stale.saturating_add(1),
                Entry::Dropped => counts.dropped = counts.dropped.saturating_add(1),
            }
            start = start.advanced_by(u32::from(block.duration));
        }
        counts
    }

    /// `block`, starting at `start`, entered in the event it reports.
    fn enter(
        &mut self,
        from: (Ssrc, Duration),
        start: Timestamp,
        block: TelephoneEvent,
        events: &mut Vec<HeardEvent>,
        cap: usize,
    ) -> Entry {
        if self.update_latest(start, block, events) {
            return Entry::Kept;
        }
        match self.update_earlier(start, block, events) {
            Some(true) => Entry::Kept,
            Some(false) => Entry::Stale,
            None if self.open(from, start, block, events, cap) => Entry::Kept,
            None => Entry::Dropped,
        }
    }

    /// `block`, starting at `start`, entered in an earlier recent event of
    /// its timestamp and code: true when that event had not ended, false
    /// when it had and the block is ignored; `None` when it matches none.
    fn update_earlier(
        &mut self,
        start: Timestamp,
        block: TelephoneEvent,
        events: &mut [HeardEvent],
    ) -> Option<bool> {
        let earlier = self.recent_events.len().saturating_sub(1);
        for recent in self.recent_events.iter_mut().take(earlier) {
            let Some(entry) = events.get_mut(recent.index) else {
                continue;
            };
            if entry.event != block.event || recent.segment_start != start {
                continue;
            }
            if entry.ended {
                return Some(false);
            }
            recent.segment_duration = recent.segment_duration.max(block.duration);
            entry.duration = recent.before.saturating_add(u32::from(recent.segment_duration));
            entry.ended |= block.end;
            return Some(true);
        }
        None
    }

    /// `block`, starting at `start`, entered in the event this source sent
    /// last when it reports that event's segment or the segment after it;
    /// false when it reports another event.
    fn update_latest(
        &mut self,
        start: Timestamp,
        block: TelephoneEvent,
        events: &mut [HeardEvent],
    ) -> bool {
        let Some(open) = self.recent_events.back_mut() else {
            return false;
        };
        let Some(entry) = events.get_mut(open.index) else {
            return false;
        };
        if entry.event != block.event {
            return false;
        }
        if open.segment_start == start {
            open.segment_duration = open.segment_duration.max(block.duration);
        } else if !entry.ended
            && open.segment_duration == SEGMENT_MAX
            && start == open.segment_start.advanced_by(u32::from(SEGMENT_MAX))
        {
            open.before = open.before.saturating_add(u32::from(SEGMENT_MAX));
            open.segment_start = start;
            open.segment_duration = block.duration;
        } else {
            return false;
        }
        entry.duration = open.before.saturating_add(u32::from(open.segment_duration));
        entry.ended |= block.end;
        true
    }

    /// `block`, starting at `start`, entered as a new event, the source's
    /// latest, unless `events` holds `cap` already.
    fn open(
        &mut self,
        (ssrc, at): (Ssrc, Duration),
        start: Timestamp,
        block: TelephoneEvent,
        events: &mut Vec<HeardEvent>,
        cap: usize,
    ) -> bool {
        if events.len() >= cap {
            return false;
        }
        if self.recent_events.len() >= RECENT_EVENTS {
            self.recent_events.pop_front();
        }
        self.recent_events.push_back(OpenEvent {
            index: events.len(),
            segment_start: start,
            segment_duration: block.duration,
            before: 0,
        });
        events.push(HeardEvent {
            ssrc,
            event: block.event,
            volume: block.volume,
            at,
            start,
            duration: u32::from(block.duration),
            ended: block.end,
        });
        true
    }

    /// The SR this source sent, read at `at`.
    pub(crate) fn sender_report(&mut self, info: SenderInfo, at: Duration) {
        self.sender = Some((info, at));
    }

    pub(crate) fn cname(&mut self, cname: String) {
        self.cname = Some(cname);
    }

    pub(crate) fn goodbye(&mut self) {
        self.said_goodbye = true;
    }

    /// The report block of this source at `now` (RFC 3550 §6.4.1), when it
    /// sent RTP since the last one; the next block's interval starts here.
    pub(crate) fn report_block(&mut self, ssrc: Ssrc, now: Duration) -> Option<ReportBlock> {
        let tracker = self.tracker.as_mut().filter(|_| self.heard_since_report)?;
        self.heard_since_report = false;
        let reception = tracker.snapshot();
        let (last_sr, delay_since_last_sr) = match self.sender {
            Some((info, at)) => (info.ntp.middle(), dlsr_units(now.saturating_sub(at))),
            None => (0, 0),
        };
        Some(ReportBlock {
            ssrc,
            fraction_lost: reception.fraction_lost,
            cumulative_lost: reception.cumulative_lost,
            extended_highest_seq: tracker.highest().report_field(),
            jitter: self.jitter >> 4,
            last_sr,
            delay_since_last_sr,
        })
    }

    /// The source as its owner reads it.
    pub(crate) fn heard(&self, ssrc: Ssrc) -> HeardStream {
        HeardStream {
            ssrc,
            packets: self.packets,
            octets: self.octets,
            expected: self.tracker.map_or(0, |t| t.expected()),
            received: self.tracker.map_or(0, |t| t.received()),
            restarts: self.tracker.map_or(0, |t| t.restarts()),
            talkspurts: self.talkspurts,
            cname: self.cname.clone(),
            sender: self.sender.map(|(info, _)| info),
            said_goodbye: self.said_goodbye,
        }
    }
}

/// `elapsed` in units of 1/65536 s, modulo 2^32: the DLSR field.
fn dlsr_units(elapsed: Duration) -> u32 {
    let units = (elapsed.as_nanos() << 16) / 1_000_000_000;
    low32(u64::try_from(units).unwrap_or(u64::MAX))
}
