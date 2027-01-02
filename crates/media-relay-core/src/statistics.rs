//! What a side's party sent, as the relay took it (ADR-0096): its RTP by
//! source and in all, its RTCP apart, and what it reports of the media sent to it
//! (`reports`). It is counted once a datagram is taken
//! and decides nothing, and a packet of a source followed allocates nothing.

use std::time::Duration;

use rtp_wire::{Demux, PayloadType, RtpPacket, Ssrc};

use crate::counters::Flow;
use crate::followed::Followed;
use crate::reports::{Reported, Reports, Sent};

/// The sources of a side's party followed one by one: provisional. Of a later one
/// its packets, their instants and their payload types alone are counted, in the
/// side's sum.
pub const FOLLOWED_SOURCES: usize = 8;

/// The statistics of one side.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SideStatistics {
    /// What of the datagrams taken from the party is RTCP by its bytes
    /// (RFC 5761 §4), on either port, in the clear too.
    pub received_rtcp: Flow,
    /// What of those sent to it is RTCP by its bytes.
    pub sent_rtcp: Flow,
    followed: [Option<Followed>; FOLLOWED_SOURCES],
    /// The place of the source heard last.
    latest: usize,
    beyond: Beyond,
    reports: Reports,
}

/// The sources past [`FOLLOWED_SOURCES`], together.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Beyond {
    packets: u64,
    last: Option<Duration>,
    payload_types: PayloadTypes,
}

/// What of one RTP stream the relay took. An instant is a [`Duration`] since the
/// relay's origin.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StreamStatistics {
    /// The packets, copies included: `expected - lost + duplicated`, and in a
    /// side's sum those of the sources not followed.
    pub packets: u64,
    pub numbers: Numbers,
    pub first: Option<Duration>,
    pub last: Option<Duration>,
    /// `None` where no packet was timed.
    pub jitter: Option<JitterFigures>,
    pub payload_types: PayloadTypes,
}

/// The sequence numbers of a stream, over its restarts (RFC 3550 appendix A.1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Numbers {
    /// The numbers it went through, a gap forgiven left out.
    pub expected: u64,
    /// Those of them never taken.
    pub lost: u64,
    /// The packets whose number was taken already.
    pub duplicated: u64,
    /// The packets taken after one of a higher number, copies left out.
    pub out_of_order: u64,
    /// The times it went on from another number, far from the last or over numbers it
    /// used. An outage of 3000 packets reads as one.
    pub restarts: u64,
    /// The gaps across a statement of the side, in no other count: what the relay
    /// refused meanwhile, and any loss.
    pub gaps_forgiven: u64,
}

/// The interarrival jitter (RFC 3550 §6.4.1) over the packets it was timed at:
/// those of a payload type whose clock rate RFC 3551 fixes, but the first after a
/// marker bit, a restart or a statement, and but one whose step is past a second.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JitterFigures {
    pub mean_us: u64,
    pub highest_us: u64,
    /// The packets it was timed at.
    pub steps: u64,
}

/// A set of payload types.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PayloadTypes(u128);

impl PayloadTypes {
    pub(crate) fn insert(&mut self, payload_type: PayloadType) {
        self.0 |= 1_u128.checked_shl(u32::from(payload_type.get())).unwrap_or(0);
    }

    /// Those of the set, lowest first.
    pub fn iter(self) -> impl Iterator<Item = u8> {
        (0..=0x7f_u8).filter(move |value| self.0 & (1_u128 << value) != 0)
    }
}

impl SideStatistics {
    /// The side took a datagram of `len` bytes at `now`: `kind` by its bytes,
    /// `plain` once opened, of `party`.
    pub(crate) fn took(
        &mut self,
        kind: Demux,
        len: usize,
        plain: &[u8],
        party: u64,
        now: Duration,
    ) {
        match kind {
            Demux::Rtcp => {
                self.received_rtcp.add(len);
                self.reports.hears(plain, party, now);
            }
            Demux::Rtp => {
                if let Ok(packet) = RtpPacket::parse_opaque(plain) {
                    self.heard(&packet, now);
                }
            }
            Demux::Neither => {}
        }
    }

    /// The side sends `party` a datagram of `len` bytes, `kind` by its bytes, which
    /// arrived at `now`.
    pub(crate) fn sends(&mut self, kind: Demux, len: usize, sent: Sent, party: u64, now: Duration) {
        if kind == Demux::Rtcp {
            self.sent_rtcp.add(len);
        }
        self.reports.sends(sent, party, now);
    }

    /// The side is stated anew.
    pub(crate) fn restated(&mut self) {
        self.followed.iter_mut().flatten().for_each(Followed::restated);
    }

    fn heard(&mut self, packet: &RtpPacket<'_>, now: Duration) {
        let ssrc = packet.ssrc();
        if let Some(Some(latest)) = self.followed.get_mut(self.latest) {
            if latest.is(ssrc) {
                return latest.took(packet, now);
            }
        }
        for (place, slot) in self.followed.iter_mut().enumerate() {
            match slot {
                Some(followed) if !followed.is(ssrc) => continue,
                Some(followed) => followed.took(packet, now),
                None => *slot = Some(Followed::starting(packet, now)),
            }
            self.latest = place;
            return;
        }
        self.beyond.took(packet, now);
    }

    /// The RTP of every source the party sent from. A source not followed is heard
    /// after each that is, so the first instant is one of theirs.
    pub fn rtp(&self) -> StreamStatistics {
        let Beyond { packets, last, payload_types } = self.beyond;
        let beyond =
            StreamStatistics { packets, last, payload_types, ..StreamStatistics::default() };
        self.sources().fold(beyond, |sum, (_, source)| sum.and(&source))
    }

    /// The RTP of each source followed, in the order they were first heard.
    pub fn sources(&self) -> impl Iterator<Item = (Ssrc, StreamStatistics)> + '_ {
        self.followed.iter().flatten().map(Followed::figures)
    }

    /// What the party reported of the media sent to it; `None`: nothing.
    pub fn reported(&self) -> Option<Reported> {
        self.reports.figures()
    }

    /// The RTP packets of the sources not followed.
    pub fn unfollowed(&self) -> u64 {
        self.beyond.packets
    }
}

impl Beyond {
    fn took(&mut self, packet: &RtpPacket<'_>, now: Duration) {
        self.packets = self.packets.saturating_add(1);
        self.last = self.last.max(Some(now));
        self.payload_types.insert(packet.payload_type());
    }
}

impl StreamStatistics {
    fn and(self, other: &Self) -> Self {
        let first = [self.first, other.first].into_iter().flatten().min();
        let jitter = match (self.jitter, other.jitter) {
            (Some(one), Some(other)) => Some(one.and(other)),
            (one, other) => one.or(other),
        };
        Self {
            packets: self.packets.saturating_add(other.packets),
            numbers: self.numbers.and(&other.numbers),
            first,
            last: self.last.max(other.last),
            jitter,
            payload_types: PayloadTypes(self.payload_types.0 | other.payload_types.0),
        }
    }
}

impl Numbers {
    fn and(self, other: &Self) -> Self {
        Self {
            expected: self.expected.saturating_add(other.expected),
            lost: self.lost.saturating_add(other.lost),
            duplicated: self.duplicated.saturating_add(other.duplicated),
            out_of_order: self.out_of_order.saturating_add(other.out_of_order),
            restarts: self.restarts.saturating_add(other.restarts),
            gaps_forgiven: self.gaps_forgiven.saturating_add(other.gaps_forgiven),
        }
    }
}

impl JitterFigures {
    /// Both, the mean by the packets each was timed at.
    fn and(self, other: Self) -> Self {
        let weighed = |one: Self| u128::from(one.mean_us).saturating_mul(u128::from(one.steps));
        let steps = self.steps.saturating_add(other.steps);
        let mean = weighed(self).saturating_add(weighed(other)).checked_div(u128::from(steps));
        Self {
            mean_us: mean.and_then(|mean| u64::try_from(mean).ok()).unwrap_or(u64::MAX),
            highest_us: self.highest_us.max(other.highest_us),
            steps,
        }
    }
}
