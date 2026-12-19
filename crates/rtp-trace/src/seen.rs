//! What a trace keeps of one media datagram: an RTP or RTCP packet's header
//! fields, the payload's length and hash, never the payload; of a datagram
//! that is neither, its length and hash.

use rtp_wire::rtcp::{self, RtcpPacket};
use rtp_wire::{demux, Demux, PayloadType, RtpPacket, Seq, Ssrc, Timestamp};

use crate::hash::PayloadHash;

/// The lowest RTCP packet type a port shared with RTP carries (RFC 5761 §4).
const FIRST_RTCP_TYPE: u8 = 192;

/// The highest RTCP packet type a port shared with RTP carries.
const LAST_RTCP_TYPE: u8 = 223;

/// The fields of an RTP fixed header (RFC 3550 §5.1), the length of the
/// payload with its padding removed, and the padding octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RtpFields {
    pub payload_type: PayloadType,
    pub marker: bool,
    pub seq: Seq,
    pub timestamp: Timestamp,
    pub ssrc: Ssrc,
    /// The payload's octets, the padding removed; `u16::MAX` for a longer
    /// one, which no UDP datagram carries.
    pub payload_len: u16,
    /// The padding octets, the count octet included; 0 when the P bit is
    /// clear.
    pub padding: u8,
}

/// The packet types of a compound RTCP packet (RFC 3550 §6.1) as a set:
/// those of 192 to 223 (RFC 5761 §4) one bit each, and whether a packet of
/// any other type is in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct RtcpTypes {
    shared_port_types: u32,
    other: bool,
}

impl RtcpTypes {
    /// The set with `packet_type` added.
    fn with(self, packet_type: u8) -> Self {
        match bit_of(packet_type) {
            Some(bit) => Self { shared_port_types: self.shared_port_types | bit, ..self },
            None => Self { other: true, ..self },
        }
    }

    /// Whether a packet of `packet_type`, one of 192 to 223, is in the
    /// compound; `false` for any other type, which
    /// [`has_other`](Self::has_other) answers for as a whole.
    pub fn contains(self, packet_type: u8) -> bool {
        bit_of(packet_type).is_some_and(|bit| self.shared_port_types & bit != 0)
    }

    /// The types of 192 to 223 in the compound, in increasing order.
    pub fn shared_port_types(self) -> impl Iterator<Item = u8> {
        (FIRST_RTCP_TYPE..=LAST_RTCP_TYPE).filter(move |t| self.contains(*t))
    }

    /// Whether the compound holds a packet of a type below 192 or above 223.
    pub const fn has_other(self) -> bool {
        self.other
    }
}

/// The bit of `packet_type` in [`RtcpTypes`], for a type of 192 to 223.
fn bit_of(packet_type: u8) -> Option<u32> {
    packet_type.checked_sub(FIRST_RTCP_TYPE).and_then(|bit| 1u32.checked_shl(u32::from(bit)))
}

/// What a trace keeps of a compound RTCP packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RtcpFields {
    /// The type of the compound's first packet: an SR or an RR in a full
    /// compound (RFC 3550 §6.1), any type in a reduced-size one (RFC 5506).
    pub first_type: u8,
    pub types: RtcpTypes,
    /// The packets of the compound; 255 for more.
    pub packets: u8,
    /// The SSRC in the first four octets of the first packet's body: the
    /// sender of an SR, RR or APP, the first chunk's source of an SDES, the
    /// first source leaving in a BYE; `None` when the body is shorter.
    pub sender: Option<Ssrc>,
}

/// An RTP packet, a compound RTCP packet, or a datagram that is neither.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Packet {
    Rtp(RtpFields),
    Rtcp(RtcpFields),
    /// A datagram `rtp-wire` reads as neither, of `len` octets; `u16::MAX`
    /// for a longer one.
    Unreadable {
        len: u16,
    },
}

/// One media datagram as a trace keeps it: its packet's fields and the
/// [`PayloadHash`] of the RTP payload, its padding removed, or of the
/// whole datagram for any other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Seen {
    pub packet: Packet,
    pub hash: PayloadHash,
}

impl Seen {
    /// What a trace keeps of `datagram`, which crossed between two media
    /// endpoints: what [`read`](Self::read) reads of it, else an
    /// [`Packet::Unreadable`] of its length.
    pub fn of(datagram: &[u8]) -> Self {
        Self::read(datagram).unwrap_or_else(|| Self {
            packet: Packet::Unreadable { len: u16::try_from(datagram.len()).unwrap_or(u16::MAX) },
            hash: PayloadHash::of(datagram),
        })
    }

    /// The RTP or RTCP packet of `datagram`: an RTP packet when [`demux`]
    /// says RTP and [`RtpPacket::parse`] reads it, a compound RTCP packet
    /// when [`demux`] says RTCP and [`rtcp::packets`] walks it to its end
    /// with one packet at least; `None` for any other datagram.
    pub fn read(datagram: &[u8]) -> Option<Self> {
        match demux(datagram) {
            Demux::Rtp => RtpPacket::parse(datagram).ok().map(|rtp| Self {
                packet: Packet::Rtp(rtp_fields(&rtp)),
                hash: PayloadHash::of(rtp.payload()),
            }),
            Demux::Rtcp => rtcp_fields(datagram).map(|fields| Self {
                packet: Packet::Rtcp(fields),
                hash: PayloadHash::of(datagram),
            }),
            Demux::Neither => None,
        }
    }

    /// The RTP fields, for an RTP packet.
    pub const fn rtp(&self) -> Option<&RtpFields> {
        match &self.packet {
            Packet::Rtp(rtp) => Some(rtp),
            Packet::Rtcp(_) | Packet::Unreadable { .. } => None,
        }
    }

    /// The SSRC the packet is sent from: an RTP packet's, an RTCP
    /// compound's [`sender`](RtcpFields::sender); `None` for an unreadable
    /// datagram, which belongs to no flow.
    pub const fn ssrc(&self) -> Option<Ssrc> {
        match &self.packet {
            Packet::Rtp(rtp) => Some(rtp.ssrc),
            Packet::Rtcp(rtcp) => rtcp.sender,
            Packet::Unreadable { .. } => None,
        }
    }
}

fn rtp_fields(rtp: &RtpPacket<'_>) -> RtpFields {
    RtpFields {
        payload_type: rtp.payload_type(),
        marker: rtp.marker(),
        seq: rtp.seq(),
        timestamp: rtp.timestamp(),
        ssrc: rtp.ssrc(),
        payload_len: u16::try_from(rtp.payload().len()).unwrap_or(u16::MAX),
        padding: rtp.padding(),
    }
}

/// The fields of the compound `datagram`, or `None` when the walk stops on
/// a packet it cannot read.
fn rtcp_fields(datagram: &[u8]) -> Option<RtcpFields> {
    let mut first: Option<RtcpPacket<'_>> = None;
    let mut types = RtcpTypes::default();
    let mut packets: u8 = 0;
    for packet in rtcp::packets(datagram) {
        let packet = packet.ok()?;
        first.get_or_insert(packet);
        types = types.with(packet.packet_type());
        packets = packets.saturating_add(1);
    }
    let first = first?;
    let sender = match first.body() {
        [s0, s1, s2, s3, ..] => Some(Ssrc::new(u32::from_be_bytes([*s0, *s1, *s2, *s3]))),
        _ => None,
    };
    Some(RtcpFields { first_type: first.packet_type(), types, packets, sender })
}
