//! What a side's party says in RTCP (RFC 3550 §6.4) of the media the side sent it.
//!
//! A party is believed on the sources sent to it alone, and once for what it heard of
//! each since it last said: a report whose highest number did not move tells of no
//! packet. A compound that cannot be read to its end, or longer than [`MOST_READ`],
//! says nothing.

use std::time::Duration;

use rtp_wire::rtcp::{packet_type, packets, ReportBlock, RtcpPacket, RtcpView};
use rtp_wire::{Demux, RtpPacket, Ssrc};

/// The sources sent to a party that its reports are read on, the last ones: provisional.
pub const REPORTED_SOURCES: usize = 8;

/// The octets of the longest compound read, an Ethernet frame's: provisional.
const MOST_READ: usize = 1_500;

/// The highest jitter a report is believed on: provisional.
const MOST_JITTER: Duration = Duration::from_secs(1);

/// The longest round trip: provisional.
const MOST_ROUND_TRIP: Duration = Duration::from_secs(5);

/// The mean of the reports of a side's party on the sources sent to it, each figure
/// of those that give it, to the nearest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reported {
    pub loss_percent: u64,
    /// `None` where no report was on a source of a clock the relay knows.
    pub jitter_ms: Option<u64>,
    /// From the relay to the party and back; `None` where no report names one of the
    /// last two sender reports sent to it of the source.
    pub round_trip_ms: Option<u64>,
    /// The reports counted.
    pub samples: u64,
}

/// What of a datagram sent to a party its reports are read by.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Sent {
    /// RTP of a source, and the clock rate of its type where RFC 3551 fixes it.
    Rtp(Ssrc, Option<u32>),
    /// The sender report of a source, by the middle of its NTP timestamp.
    SenderReport(Ssrc, u32),
    Other,
}

impl Sent {
    /// Of `plain`, in the clear, which is `kind`.
    pub(crate) fn of(kind: Demux, plain: &[u8]) -> Self {
        let sent = match kind {
            Demux::Rtp => RtpPacket::parse_opaque(plain)
                .ok()
                .map(|packet| Self::Rtp(packet.ssrc(), packet.payload_type().static_clock_rate())),
            Demux::Rtcp => sender_report(plain),
            Demux::Neither => None,
        };
        sent.unwrap_or(Self::Other)
    }
}

/// The sender report a compound begins with (RFC 3550 §6.1).
fn sender_report(compound: &[u8]) -> Option<Sent> {
    match packets(compound).next()?.ok()?.view().ok()? {
        RtcpView::SenderReport(report) => {
            Some(Sent::SenderReport(report.ssrc(), report.sender().ntp.middle()))
        }
        _ => None,
    }
}

/// The sources sent to the party that faces a side, and the sums of what every party
/// of the side said.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Reports {
    /// The party ([`Facing`](crate::facing::Facing)) `sources` were sent to.
    party: u64,
    sources: [Option<Source>; REPORTED_SOURCES],
    /// The place of the source sent last, and its turn.
    latest: usize,
    turn: u64,
    lost_256ths: Mean,
    jitter_us: Mean,
    round_trip_us: Mean,
}

/// A source sent to the party.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Source {
    ssrc: Ssrc,
    /// The clock rate of its last packet, where it is known.
    rate: Option<u32>,
    /// When it last became the one sent, in the order of such changes.
    turn: u64,
    /// The last two sender reports of it sent, and when: a report may cross the last.
    sender_reports: [Option<(u32, Duration)>; 2],
    /// The highest number the party last said it heard.
    heard: Option<u32>,
}

/// What a compound says of each source, by its place.
type Said = [Option<ReportBlock>; REPORTED_SOURCES];

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Mean {
    sum: u64,
    of: u64,
}

impl Reports {
    /// `sent` goes to `party` at `now`.
    pub(crate) fn sends(&mut self, sent: Sent, party: u64, now: Duration) {
        match sent {
            Sent::Rtp(ssrc, rate) => self.sends_rtp(ssrc, rate, party),
            Sent::SenderReport(ssrc, middle) => {
                let mut sources = self.sources.iter_mut().flatten();
                if let Some(source) = sources.find(|source| source.ssrc == ssrc) {
                    let [last, _] = source.sender_reports;
                    source.sender_reports = [Some((middle, now)), last];
                }
            }
            Sent::Other => {}
        }
    }

    fn sends_rtp(&mut self, ssrc: Ssrc, rate: Option<u32>, party: u64) {
        if self.party != party {
            let Self { lost_256ths, jitter_us, round_trip_us, .. } = *self;
            *self = Self { party, lost_256ths, jitter_us, round_trip_us, ..Self::default() };
        }
        if let Some(Some(latest)) = self.sources.get_mut(self.latest) {
            if latest.ssrc == ssrc {
                latest.rate = rate;
                return;
            }
        }
        self.turn = self.turn.saturating_add(1);
        let turn = self.turn;
        let holds = |slot: &Option<Source>| slot.is_some_and(|source| source.ssrc == ssrc);
        let held = self.sources.iter().position(holds);
        let Some(place) = held.or_else(|| self.sent_longest_ago()) else { return };
        let Some(slot) = self.sources.get_mut(place) else { return };
        self.latest = place;
        match slot {
            Some(source) if held.is_some() => (source.rate, source.turn) = (rate, turn),
            _ => *slot = Some(Source { ssrc, rate, turn, sender_reports: [None; 2], heard: None }),
        }
    }

    /// The first empty place, else that of the source sent longest ago.
    fn sent_longest_ago(&self) -> Option<usize> {
        let turns = self.sources.iter().map(|slot| slot.map(|source| source.turn));
        turns.enumerate().min_by_key(|(_, turn)| *turn).map(|(place, _)| place)
    }

    /// `party` says `compound`, in the clear, at `now`.
    pub(crate) fn hears(&mut self, compound: &[u8], party: u64, now: Duration) {
        if self.party != party {
            return;
        }
        let Some(said) = read(compound, &self.sources) else { return };
        let Self { sources, lost_256ths, jitter_us, round_trip_us, .. } = self;
        for (source, block) in sources.iter_mut().zip(said) {
            let (Some(source), Some(block)) = (source, block) else { continue };
            if !source.goes_on(&block) {
                continue;
            }
            lost_256ths.add(u64::from(block.fraction_lost));
            source.jitter_us(&block).into_iter().for_each(|jitter| jitter_us.add(jitter));
            source.round_trip_us(&block, now).into_iter().for_each(|trip| round_trip_us.add(trip));
        }
    }

    pub(crate) fn figures(&self) -> Option<Reported> {
        Some(Reported {
            loss_percent: self.lost_256ths.scaled(100, 256)?,
            jitter_ms: self.jitter_us.scaled(1, 1_000),
            round_trip_ms: self.round_trip_us.scaled(1, 1_000),
            samples: self.lost_256ths.of,
        })
    }
}

impl Source {
    /// Whether the party heard more of the source since it last said, as `block` has it.
    fn goes_on(&mut self, block: &ReportBlock) -> bool {
        let highest = block.extended_highest_seq;
        self.heard.replace(highest) != Some(highest)
    }

    fn jitter_us(&self, block: &ReportBlock) -> Option<u64> {
        let micros = u64::from(block.jitter).saturating_mul(1_000_000);
        let micros = micros.checked_div(u64::from(self.rate?))?;
        (Duration::from_micros(micros) <= MOST_JITTER).then_some(micros)
    }

    /// The time since the sender report `block` names, but the party's delay.
    fn round_trip_us(&self, block: &ReportBlock, now: Duration) -> Option<u64> {
        let named = |(middle, _): &&(u32, Duration)| *middle != 0 && *middle == block.last_sr;
        let (_, sent) = self.sender_reports.iter().flatten().find(named)?;
        let delay = u64::from(block.delay_since_last_sr).saturating_mul(1_000_000) >> 16;
        let trip = now.checked_sub(*sent)?.checked_sub(Duration::from_micros(delay))?;
        (trip <= MOST_ROUND_TRIP).then(|| u64::try_from(trip.as_micros()).ok()).flatten()
    }
}

impl Mean {
    fn add(&mut self, one: u64) {
        self.sum = self.sum.saturating_add(one);
        self.of = self.of.saturating_add(1);
    }

    /// The mean times `by / per`, to the nearest; `None` of nothing.
    fn scaled(&self, by: u64, per: u64) -> Option<u64> {
        let of = self.of.saturating_mul(per);
        self.sum.saturating_mul(by).saturating_add(of / 2).checked_div(of)
    }
}

/// The first block of `compound` on each of `sources`; `None` where it is not read.
fn read(compound: &[u8], sources: &[Option<Source>; REPORTED_SOURCES]) -> Option<Said> {
    if compound.len() > MOST_READ {
        return None;
    }
    let mut said = Said::default();
    for packet in packets(compound) {
        for block in blocks(&packet.ok()?)? {
            let on_it =
                |slot: &Option<Source>| slot.is_some_and(|source| source.ssrc == block.ssrc);
            let place = sources.iter().position(on_it);
            if let Some(slot) = place.and_then(|place| said.get_mut(place)) {
                slot.get_or_insert(block);
            }
        }
    }
    Some(said)
}

/// The blocks of `packet`, none where it is no report; `None` where it holds fewer than
/// it counts.
fn blocks<'a>(packet: &RtcpPacket<'a>) -> Option<impl Iterator<Item = ReportBlock> + 'a> {
    let (sender, receiver) = match packet.packet_type() {
        packet_type::SR | packet_type::RR => match packet.view().ok()? {
            RtcpView::SenderReport(report) => (Some(report.reports()), None),
            RtcpView::ReceiverReport(report) => (None, Some(report.reports())),
            _ => (None, None),
        },
        _ => (None, None),
    };
    Some(sender.into_iter().flatten().chain(receiver.into_iter().flatten()))
}
