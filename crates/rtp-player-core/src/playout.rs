//! The playout of a listener's tape: the audio an endpoint plays of the
//! G.711 packets it took, on its own clock, through a playout buffer of a
//! fixed depth. Pure: the packets come with the instants they were read.
//!
//! - A talkspurt starts at the first packet, at a packet of a source never
//!   heard, at a packet of another source heard before that carries the
//!   marker, and at a packet of the playing source that carries the marker
//!   and whose timestamp does not follow the talkspurt's last (RFC 3551
//!   §4.1). Its first packet plays one depth after it was read; every other
//!   packet of it plays at that instant plus its timestamp's distance from
//!   the first's, so reordering within the depth is undone.
//! - A packet read after its playout instant is late, not played, counted.
//! - A packet heard again (the same source, sequence number and timestamp)
//!   plays once; the copy is counted.
//! - A packet of a payload type other than the stated one is not decoded,
//!   counted.
//! - One stream plays at a time: a talkspurt takes the playout over from
//!   its first instant, and what an earlier one left to play past it is not
//!   played. A packet of a source taken over, without the marker, is not
//!   played, counted: an endpoint that renders one stream follows the
//!   latest source, not two at once.
//! - What no packet covers is silence: no concealment.
//!
//! The timeline holds `max_samples` at most; past it, or where the tape
//! itself dropped packets, the output says it is truncated.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use rtp_wire::{Arrival, SeqLimits, SeqTracker, Ssrc, Timestamp};

use crate::clock::{instant_of, ticks_floor};
use crate::codec::Codec;
use crate::heard::Limits;
use crate::tape::{Tape, TapedPacket};

/// The depth of a playout buffer where none is stated: 60 ms, provisional.
pub const PLAYOUT_DEPTH: Duration = Duration::from_millis(60);

/// How an endpoint plays what it took: the one payload type it decodes,
/// how long after its first packet a talkspurt starts playing, and the
/// samples its timeline holds at most.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlayoutConfig {
    pub payload_type: u8,
    pub depth: Duration,
    pub max_samples: usize,
}

impl PlayoutConfig {
    /// The playout of `codec`'s payload type at [`PLAYOUT_DEPTH`], its
    /// timeline bounded as a listener bounds its PCM.
    pub fn of(codec: Codec) -> Self {
        Self {
            payload_type: codec.payload_number(),
            depth: PLAYOUT_DEPTH,
            max_samples: Limits::default().pcm_samples,
        }
    }
}

/// What a playout counted of the packets on its tape. Each packet is
/// counted once among `played`, `late`, `duplicates`, `other_payload` and
/// `superseded`; `reordered` counts those of the played and the late that
/// arrived after a packet numbered later.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PlayoutCounts {
    pub played: u64,
    pub late: u64,
    pub duplicates: u64,
    pub reordered: u64,
    pub other_payload: u64,
    pub superseded: u64,
    pub talkspurts: u64,
    pub sources: u64,
}

/// The audio an endpoint played: 8 kHz samples from the instant `from` on
/// the listener's clock, silence where no packet played; what it counted;
/// and whether it is truncated, by the tape's bound or the timeline's.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Played {
    pub from: Duration,
    pub samples: Vec<i16>,
    pub counts: PlayoutCounts,
    pub truncated: bool,
}

/// What `tape` plays under `config`.
pub fn play_out(tape: &Tape, config: PlayoutConfig) -> Played {
    let mut playout = Playout::new(config);
    for packet in &tape.packets {
        playout.take(packet);
    }
    playout.render(tape.dropped > 0)
}

/// One talkspurt: its source, the tick its first packet plays at and that
/// packet's timestamp, the timestamp after its latest samples, and the
/// tick the next talkspurt took the playout over at.
struct Talkspurt {
    ssrc: Ssrc,
    anchor_tick: i64,
    anchor_ts: Timestamp,
    next_ts: Timestamp,
    cut_at: i64,
}

/// A packet's samples placed at the tick they play from.
struct Placement<'t> {
    talkspurt: usize,
    tick: i64,
    samples: &'t [i16],
}

struct Playout<'t> {
    config: PlayoutConfig,
    depth_ticks: i64,
    counts: PlayoutCounts,
    seen: BTreeSet<(u32, u16, u32)>,
    trackers: BTreeMap<Ssrc, SeqTracker>,
    talkspurts: Vec<Talkspurt>,
    placements: Vec<Placement<'t>>,
}

impl<'t> Playout<'t> {
    fn new(config: PlayoutConfig) -> Self {
        Self {
            config,
            depth_ticks: tick_of(config.depth),
            counts: PlayoutCounts::default(),
            seen: BTreeSet::new(),
            trackers: BTreeMap::new(),
            talkspurts: Vec::new(),
            placements: Vec::new(),
        }
    }

    fn take(&mut self, packet: &'t TapedPacket) {
        let counts = &mut self.counts;
        if packet.payload_type != self.config.payload_type {
            counts.other_payload = counts.other_payload.saturating_add(1);
            return;
        }
        let key = (packet.ssrc.get(), packet.seq.get(), packet.timestamp.get());
        if !self.seen.insert(key) {
            counts.duplicates = counts.duplicates.saturating_add(1);
            return;
        }
        let new_source = !self.trackers.contains_key(&packet.ssrc);
        let reordered = self.track(packet);
        if !self.follows(packet, new_source) {
            self.counts.superseded = self.counts.superseded.saturating_add(1);
            return;
        }
        if reordered {
            self.counts.reordered = self.counts.reordered.saturating_add(1);
        }
        let at_tick = tick_of(packet.at);
        let Some((index, current)) = self.talkspurts.iter_mut().enumerate().next_back() else {
            return;
        };
        let play_tick = current
            .anchor_tick
            .saturating_add(i64::from(current.anchor_ts.distance(packet.timestamp)));
        if at_tick > play_tick {
            self.counts.late = self.counts.late.saturating_add(1);
            return;
        }
        let len = u32::try_from(packet.samples.len()).unwrap_or(u32::MAX);
        let end_ts = packet.timestamp.advanced_by(len);
        if end_ts.is_after(current.next_ts) {
            current.next_ts = end_ts;
        }
        self.placements.push(Placement {
            talkspurt: index,
            tick: play_tick,
            samples: &packet.samples,
        });
        self.counts.played = self.counts.played.saturating_add(1);
    }

    /// Whether `packet` arrived after one of its source numbered later.
    fn track(&mut self, packet: &TapedPacket) -> bool {
        match self.trackers.get_mut(&packet.ssrc) {
            Some(tracker) => matches!(tracker.observe(packet.seq), Arrival::Reordered { .. }),
            None => {
                self.trackers
                    .insert(packet.ssrc, SeqTracker::start(packet.seq, SeqLimits::RFC_3550));
                self.counts.sources = self.counts.sources.saturating_add(1);
                false
            }
        }
    }

    /// Whether `packet` plays in the current talkspurt or one it starts;
    /// false where its source was taken over.
    fn follows(&mut self, packet: &TapedPacket, new_source: bool) -> bool {
        let starts = match self.talkspurts.last() {
            None => true,
            Some(current) if current.ssrc != packet.ssrc => new_source || packet.marker,
            Some(current) => packet.marker && packet.timestamp != current.next_ts,
        };
        let taken_over = self.talkspurts.last().is_some_and(|current| current.ssrc != packet.ssrc);
        if starts {
            self.start(packet);
            return true;
        }
        !taken_over
    }

    fn start(&mut self, packet: &TapedPacket) {
        let anchor_tick = tick_of(packet.at).saturating_add(self.depth_ticks);
        if let Some(previous) = self.talkspurts.last_mut() {
            previous.cut_at = previous.cut_at.min(anchor_tick);
        }
        self.talkspurts.push(Talkspurt {
            ssrc: packet.ssrc,
            anchor_tick,
            anchor_ts: packet.timestamp,
            next_ts: packet.timestamp,
            cut_at: i64::MAX,
        });
        self.counts.talkspurts = self.counts.talkspurts.saturating_add(1);
    }

    /// The samples of each placement up to the tick its talkspurt was taken
    /// over at.
    fn visible(&self, placement: &Placement<'t>) -> &'t [i16] {
        let cut_at = self.talkspurts.get(placement.talkspurt).map_or(i64::MAX, |t| t.cut_at);
        let room = usize::try_from(cut_at.saturating_sub(placement.tick)).unwrap_or(0);
        placement.samples.get(..room).unwrap_or(placement.samples)
    }

    fn render(self, tape_truncated: bool) -> Played {
        let spans: Vec<(i64, &[i16])> = self
            .placements
            .iter()
            .map(|placement| (placement.tick, self.visible(placement)))
            .filter(|(_, samples)| !samples.is_empty())
            .collect();
        let origin = spans.iter().map(|(tick, _)| *tick).min().unwrap_or(0);
        let end = spans.iter().map(|(tick, samples)| tick.saturating_add(len_of(samples))).max();
        let span =
            usize::try_from(end.unwrap_or(origin).saturating_sub(origin)).unwrap_or(usize::MAX);
        let held = span.min(self.config.max_samples);
        let mut samples = vec![0i16; held];
        for (tick, played) in &spans {
            let start = usize::try_from(tick.saturating_sub(origin)).unwrap_or(usize::MAX);
            let slots = samples.get_mut(start..).into_iter().flatten();
            for (slot, sample) in slots.zip(played.iter()) {
                *slot = *sample;
            }
        }
        Played {
            from: instant_of(u64::try_from(origin).unwrap_or(0)),
            samples,
            counts: self.counts,
            truncated: tape_truncated || span > held,
        }
    }
}

fn tick_of(at: Duration) -> i64 {
    i64::try_from(ticks_floor(at)).unwrap_or(i64::MAX)
}

fn len_of(samples: &[i16]) -> i64 {
    i64::try_from(samples.len()).unwrap_or(i64::MAX)
}
