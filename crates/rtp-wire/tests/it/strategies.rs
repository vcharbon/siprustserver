//! The proptest strategies of arbitrary wire fields, shared by the
//! write-then-read properties.

use proptest::collection::vec;
use proptest::option;
use proptest::prelude::*;
use rtp_wire::rtcp::{NtpTime, ReportBlock, SenderInfo, MAX_CUMULATIVE_LOST, MIN_CUMULATIVE_LOST};
use rtp_wire::{Extension, PayloadType, RtpHeader, Seq, Ssrc, Timestamp};

pub fn ssrc() -> impl Strategy<Value = Ssrc> {
    any::<u32>().prop_map(Ssrc::new)
}

pub fn payload_type() -> impl Strategy<Value = PayloadType> {
    (0u8..=127).prop_map(|v| PayloadType::new(v).expect("7 bits"))
}

/// The fields of an RTP header, its CSRCs and its extension owned.
#[derive(Debug, Clone)]
pub struct Header {
    pub marker: bool,
    pub payload_type: PayloadType,
    pub seq: Seq,
    pub timestamp: Timestamp,
    pub ssrc: Ssrc,
    pub csrcs: Vec<Ssrc>,
    pub extension: Option<(u16, Vec<u8>)>,
    pub padding: u8,
}

impl Header {
    pub fn rtp_header(&self) -> RtpHeader<'_> {
        RtpHeader {
            marker: self.marker,
            payload_type: self.payload_type,
            seq: self.seq,
            timestamp: self.timestamp,
            ssrc: self.ssrc,
            csrcs: &self.csrcs,
            extension: self
                .extension
                .as_ref()
                .map(|(profile, body)| Extension { profile: *profile, body }),
            padding: self.padding,
        }
    }

    /// The bytes before the payload.
    pub fn len(&self) -> usize {
        12 + 4 * self.csrcs.len() + self.extension.as_ref().map_or(0, |(_, body)| 4 + body.len())
    }

    /// The bytes of the packet of this header and `payload`.
    pub fn packet_len(&self, payload: &[u8]) -> usize {
        self.len() + payload.len() + usize::from(self.padding)
    }

    /// The packet of this header and `payload`.
    pub fn packet(&self, payload: &[u8]) -> Vec<u8> {
        let mut buf = vec![0; self.packet_len(payload)];
        let n = self.rtp_header().write(payload, &mut buf).expect("fits");
        buf.truncate(n);
        buf
    }
}

pub fn header() -> impl Strategy<Value = Header> {
    (
        any::<bool>(),
        payload_type(),
        any::<u16>(),
        any::<u32>(),
        ssrc(),
        vec(ssrc(), 0..=15),
        option::of((any::<u16>(), (0usize..=8).prop_flat_map(|w| vec(any::<u8>(), w * 4)))),
        prop_oneof![Just(0u8), 1u8..=8, any::<u8>()],
    )
        .prop_map(|(marker, payload_type, seq, ts, ssrc, csrcs, extension, padding)| Header {
            marker,
            payload_type,
            seq: Seq::new(seq),
            timestamp: Timestamp::new(ts),
            ssrc,
            csrcs,
            extension,
            padding,
        })
}

pub fn report_block() -> impl Strategy<Value = ReportBlock> {
    (
        ssrc(),
        any::<u8>(),
        MIN_CUMULATIVE_LOST..=MAX_CUMULATIVE_LOST,
        any::<u32>(),
        any::<u32>(),
        any::<u32>(),
        any::<u32>(),
    )
        .prop_map(|(ssrc, fraction_lost, cumulative_lost, highest, jitter, lsr, dlsr)| {
            ReportBlock {
                ssrc,
                fraction_lost,
                cumulative_lost,
                extended_highest_seq: highest,
                jitter,
                last_sr: lsr,
                delay_since_last_sr: dlsr,
            }
        })
}

pub fn sender_info() -> impl Strategy<Value = SenderInfo> {
    (any::<u32>(), any::<u32>(), any::<u32>(), any::<u32>(), any::<u32>()).prop_map(
        |(seconds, fraction, ts, packets, octets)| SenderInfo {
            ntp: NtpTime { seconds, fraction },
            rtp_timestamp: Timestamp::new(ts),
            packet_count: packets,
            octet_count: octets,
        },
    )
}

/// A text of up to 255 bytes, multi-byte UTF-8 included.
pub fn text() -> impl Strategy<Value = String> {
    "\\PC{0,80}".prop_filter("at most 255 bytes", |s| s.len() <= 255)
}
