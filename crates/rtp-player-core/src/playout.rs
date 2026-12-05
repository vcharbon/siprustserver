//! The playout of a listener's tape: the audio an endpoint plays of the
//! G.711 packets it took, on its own clock, through a playout buffer of a
//! fixed depth. Pure: the packets come with the instants they were read.
//!
//! - Each source (SSRC) plays on its own. Its talkspurt starts at its first
//!   packet, and at a packet that carries the marker and whose timestamp
//!   does not follow the talkspurt's last (RFC 3551 §4.1). Its first packet
//!   plays one depth after it was read; every other packet of it plays at
//!   that instant plus its timestamp's distance from the first's, so
//!   reordering within the depth is undone. A talkspurt plays nothing past
//!   the first instant of its source's next one.
//! - A packet read after its playout instant is late, not played, counted.
//!   The [`LATE_IN_A_ROW_RESYNC`]th in a row, none of them read after a
//!   packet of their source numbered later, re-anchors its talkspurt: it
//!   plays one depth after it was read, and the talkspurt plays on from it.
//! - A packet heard again (the same source, sequence number and timestamp)
//!   plays once; the copy is counted.
//! - A packet of a payload type other than the stated one is not decoded,
//!   counted.
//! - A source plays once two of its packets, of any payload type, with
//!   consecutive sequence numbers have arrived (RFC 3550 appendix A.1's
//!   probation), its packets before them included; a source that never sends two plays nothing, its
//!   packets counted unconfirmed. Where two confirmed sources play at once
//!   their samples add, as a receiver that renders every source of its
//!   session mixes them; a source that stops as another starts, a restart,
//!   plays as a switch.
//! - What no packet covers is silence: no concealment.
//!
//! The timeline holds `max_samples` at most; past it, or where the tape
//! itself dropped packets, the output says it is truncated. A source the
//! listener refused past its bound of sources is neither taped nor in
//! [`Tape::dropped`]: its caller reads `Heard::refused_sources` above 0 as
//! truncated too.
//!
//! Known limits: a timestamp jump with no marker plays where its timestamp
//! puts it, forward after a silence as long as the jump, backward as late
//! packets until a resync; a sender clock 1 % fast grows the delay without
//! bound, 1 % slow costs a resync and its late packets each time the drift
//! passes the depth; with a marker on every packet, a packet out of order
//! starts a talkspurt at its arrival.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use rtp_wire::{Arrival, SeqLimits, SeqTracker, Ssrc, Timestamp};

use crate::clock::{instant_of, ticks_floor};
use crate::codec::Codec;
use crate::heard::Limits;
use crate::tape::{Tape, TapedPacket};

/// The depth of a playout buffer where none is stated: 60 ms, provisional.
pub const PLAYOUT_DEPTH: Duration = Duration::from_millis(60);

/// The late packets in a row of a talkspurt, each arrived after every packet
/// of its source numbered before it, whose last re-anchors the talkspurt:
/// the two before it stay late; provisional, as a fixed playout buffer
/// resyncs after a few.
pub const LATE_IN_A_ROW_RESYNC: u32 = 3;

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
/// `unconfirmed`, the packets in time of a source never confirmed;
/// `reordered` counts those of the played and the late that arrived after a
/// packet of their source numbered later; `resyncs` the re-anchors of a
/// talkspurt by late packets in a row; `talkspurts` and `sources` count
/// those confirmed or not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PlayoutCounts {
    pub played: u64,
    pub late: u64,
    pub duplicates: u64,
    pub reordered: u64,
    pub resyncs: u64,
    pub other_payload: u64,
    pub unconfirmed: u64,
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

/// One talkspurt of a source: the tick a packet of it plays at and that
/// packet's timestamp, its first or the one it last re-anchored at; the
/// timestamp after its latest samples; the tick its source's next talkspurt
/// starts at; and its late packets in a row.
struct Talkspurt {
    anchor_tick: i64,
    anchor_ts: Timestamp,
    next_ts: Timestamp,
    cut_at: i64,
    late_in_a_row: u32,
}

/// A packet's samples placed at the tick they play from.
struct Placement<'t> {
    ssrc: Ssrc,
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
    current: BTreeMap<Ssrc, usize>,
    placements: Vec<Placement<'t>>,
    probation: BTreeMap<Ssrc, BTreeSet<u16>>,
    confirmed: BTreeSet<Ssrc>,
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
            current: BTreeMap::new(),
            placements: Vec::new(),
            probation: BTreeMap::new(),
            confirmed: BTreeSet::new(),
        }
    }

    fn take(&mut self, packet: &'t TapedPacket) {
        self.on_probation(packet);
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
        let reordered = self.track(packet);
        if reordered {
            self.counts.reordered = self.counts.reordered.saturating_add(1);
        }
        let index = self.talkspurt_of(packet);
        let Some(play_tick) = self.play_tick(index, packet, reordered) else {
            return;
        };
        let Some(current) = self.talkspurts.get_mut(index) else {
            return;
        };
        let len = u32::try_from(packet.samples.len()).unwrap_or(u32::MAX);
        let end_ts = packet.timestamp.advanced_by(len);
        if end_ts.is_after(current.next_ts) {
            current.next_ts = end_ts;
        }
        self.placements.push(Placement {
            ssrc: packet.ssrc,
            talkspurt: index,
            tick: play_tick,
            samples: &packet.samples,
        });
    }

    /// Confirms `packet`'s source where `packet`'s sequence number is next to
    /// that of a packet of its source taken before (RFC 3550 appendix A.1's
    /// `MIN_SEQUENTIAL` of 2).
    fn on_probation(&mut self, packet: &TapedPacket) {
        if self.confirmed.contains(&packet.ssrc) {
            return;
        }
        let seq = packet.seq.get();
        let numbers = self.probation.entry(packet.ssrc).or_default();
        if numbers.contains(&seq.wrapping_sub(1)) || numbers.contains(&seq.wrapping_add(1)) {
            self.probation.remove(&packet.ssrc);
            self.confirmed.insert(packet.ssrc);
        } else {
            numbers.insert(seq);
        }
    }

    /// The tick `packet` plays from in talkspurt `index`, `None` where it is
    /// late. The [`LATE_IN_A_ROW_RESYNC`]th late packet in a row of those
    /// not `reordered` re-anchors the talkspurt one depth after its arrival.
    fn play_tick(&mut self, index: usize, packet: &TapedPacket, reordered: bool) -> Option<i64> {
        let at_tick = tick_of(packet.at);
        let talkspurt = self.talkspurts.get_mut(index)?;
        let play_tick = talkspurt
            .anchor_tick
            .saturating_add(i64::from(talkspurt.anchor_ts.distance(packet.timestamp)));
        if at_tick <= play_tick {
            talkspurt.late_in_a_row = 0;
            return Some(play_tick);
        }
        if !reordered {
            talkspurt.late_in_a_row = talkspurt.late_in_a_row.saturating_add(1);
        }
        if talkspurt.late_in_a_row < LATE_IN_A_ROW_RESYNC {
            self.counts.late = self.counts.late.saturating_add(1);
            return None;
        }
        talkspurt.anchor_tick = at_tick.saturating_add(self.depth_ticks);
        talkspurt.anchor_ts = packet.timestamp;
        talkspurt.late_in_a_row = 0;
        self.counts.resyncs = self.counts.resyncs.saturating_add(1);
        Some(talkspurt.anchor_tick)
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

    /// The talkspurt `packet` plays in: its source's current one, or one it
    /// starts.
    fn talkspurt_of(&mut self, packet: &TapedPacket) -> usize {
        let current = self.current.get(&packet.ssrc).copied();
        let follows = current
            .and_then(|index| self.talkspurts.get(index))
            .is_some_and(|t| !packet.marker || packet.timestamp == t.next_ts);
        match current {
            Some(index) if follows => index,
            _ => self.start(packet, current),
        }
    }

    /// A talkspurt `packet` starts, its source's `previous` one ending
    /// where it starts.
    fn start(&mut self, packet: &TapedPacket, previous: Option<usize>) -> usize {
        let anchor_tick = tick_of(packet.at).saturating_add(self.depth_ticks);
        if let Some(previous) = previous.and_then(|index| self.talkspurts.get_mut(index)) {
            previous.cut_at = previous.cut_at.min(anchor_tick);
        }
        let index = self.talkspurts.len();
        self.talkspurts.push(Talkspurt {
            anchor_tick,
            anchor_ts: packet.timestamp,
            next_ts: packet.timestamp,
            cut_at: i64::MAX,
            late_in_a_row: 0,
        });
        self.current.insert(packet.ssrc, index);
        self.counts.talkspurts = self.counts.talkspurts.saturating_add(1);
        index
    }

    /// The samples of each placement up to the tick its source's next
    /// talkspurt starts at.
    fn visible(&self, placement: &Placement<'t>) -> &'t [i16] {
        let cut_at = self.talkspurts.get(placement.talkspurt).map_or(i64::MAX, |t| t.cut_at);
        let room = usize::try_from(cut_at.saturating_sub(placement.tick)).unwrap_or(0);
        placement.samples.get(..room).unwrap_or(placement.samples)
    }

    fn render(self, tape_truncated: bool) -> Played {
        let (heard, unconfirmed): (Vec<&Placement<'t>>, Vec<&Placement<'t>>) =
            self.placements.iter().partition(|p| self.confirmed.contains(&p.ssrc));
        let counts = PlayoutCounts {
            played: u64::try_from(heard.len()).unwrap_or(u64::MAX),
            unconfirmed: u64::try_from(unconfirmed.len()).unwrap_or(u64::MAX),
            ..self.counts
        };
        let spans: Vec<(i64, &[i16])> = heard
            .into_iter()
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
                *slot = slot.saturating_add(*sample);
            }
        }
        Played {
            from: instant_of(u64::try_from(origin).unwrap_or(0)),
            samples,
            counts,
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
