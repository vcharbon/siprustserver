//! One numbering of a stream: its SSRC, the next sequence number, the
//! timestamp of each tick of the timeline, and the counts an SR states
//! (RFC 3550 §5.1, §6.4.1). A stream holds one numbering from its start to
//! a restart, which draws the next.

use rtp_wire::{Seq, Ssrc, Timestamp};

use crate::bits::low32;
use crate::config::Opening;
use crate::draws::Draws;

/// The SSRC draws a numbering makes before it keeps one equal to the SSRC it
/// replaces: two 32-bit draws in a row equal to it are a defect of the
/// generator, not chance.
const SSRC_DRAWS: usize = 4;

/// One numbering of a stream, as its owner hands it from one stream to
/// another ([`crate::Verb::Number`]): its SSRC and its next sequence number
/// are all that is read of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Numbering {
    ssrc: Ssrc,
    next_seq: Seq,
    first_timestamp: Timestamp,
    origin_tick: u64,
    packets: u32,
    octets: u32,
}

impl Numbering {
    /// A numbering drawn from `draws` whose timestamp at tick `origin_tick`
    /// is its random first timestamp; its SSRC differs from `replaced`.
    pub(crate) fn drawn(draws: &mut Draws, origin_tick: u64, replaced: Option<Ssrc>) -> Self {
        let mut ssrc = Ssrc::new(draws.next_u32());
        for _ in 0..SSRC_DRAWS {
            if Some(ssrc) != replaced {
                break;
            }
            ssrc = Ssrc::new(draws.next_u32());
        }
        Self {
            ssrc,
            next_seq: Seq::new(draws.next_u16()),
            first_timestamp: Timestamp::new(draws.next_u32()),
            origin_tick,
            packets: 0,
            octets: 0,
        }
    }

    /// This numbering, nothing sent in it yet, starting at `opening`.
    pub(crate) fn opening_at(self, opening: Opening) -> Self {
        let Opening { seq, timestamp } = opening;
        Self { next_seq: Seq::new(seq), first_timestamp: Timestamp::new(timestamp), ..self }
    }

    /// This numbering, nothing sent in it yet, its first timestamp that of
    /// tick `tick`.
    pub(crate) fn starts_at(&mut self, tick: u64) {
        self.origin_tick = tick;
    }

    pub const fn ssrc(&self) -> Ssrc {
        self.ssrc
    }

    /// The sequence number of the next packet.
    pub const fn next_seq(&self) -> Seq {
        self.next_seq
    }

    /// This numbering moved by `ticks` of the media clock and `numbers`
    /// sequence numbers, each modulo its field.
    pub(crate) fn leap(&mut self, ticks: i64, numbers: i16) {
        self.first_timestamp = self.first_timestamp.advanced_by(low32(ticks.cast_unsigned()));
        self.next_seq = self.next_seq.advanced_by(numbers.cast_unsigned());
    }

    /// The timestamp of tick `tick` of the timeline: the first timestamp
    /// advanced by the ticks since the numbering's origin, modulo 2^32.
    pub(crate) fn timestamp_at(&self, tick: u64) -> Timestamp {
        self.first_timestamp.advanced_by(low32(tick.wrapping_sub(self.origin_tick)))
    }

    /// The sequence number of the next packet, taken.
    pub(crate) fn take_seq(&mut self, payload_len: usize) -> Seq {
        let seq = self.next_seq;
        self.next_seq = seq.advanced_by(1);
        self.packets = self.packets.wrapping_add(1);
        let octets = u32::try_from(payload_len).unwrap_or(u32::MAX);
        self.octets = self.octets.wrapping_add(octets);
        seq
    }

    /// The RTP packets sent in this numbering, modulo 2^32 (RFC 3550 §6.4.1).
    pub(crate) const fn packets(&self) -> u32 {
        self.packets
    }

    /// The payload octets sent in this numbering, modulo 2^32.
    pub(crate) const fn octets(&self) -> u32 {
        self.octets
    }
}
