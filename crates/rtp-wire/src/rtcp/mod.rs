//! RTCP (RFC 3550 §6): the walk of a compound packet, the views of the
//! packets it reads (SR, RR, SDES, BYE), and their writers.
//!
//! The walk checks, of each packet, what reading it needs: version 2, a
//! header and the length it states within the datagram, a padding count
//! that is a multiple of four within the packet. The packets' lengths add up to the datagram's, or the
//! walk ends with an error. It leaves to its caller the rules of a compound
//! packet as a whole (RFC 3550 §6.1, appendix A.2): the first packet an SR
//! or an RR, padding on the last packet only, an SDES CNAME in each
//! compound packet. Reduced-size RTCP (RFC 5506) lifts the first two, and
//! the walk reads it as it reads any other.

mod bye;
mod error;
mod report;
mod sdes;
mod write;

pub use bye::Goodbye;
pub use error::RtcpError;
pub use report::{
    NtpTime, ReceiverReport, ReportBlock, SenderInfo, SenderReport, MAX_CUMULATIVE_LOST,
    MIN_CUMULATIVE_LOST,
};
pub use sdes::{SdesChunk, SdesItem, SdesItemKind, SourceDescription};
pub use write::{write_bye, write_cname, write_receiver_report, write_sender_report};

use crate::cursor::Reader;
use crate::rtp::{version_of, PADDING_BIT, VERSION_2, VERSION_MASK};

/// The packet types this crate reads (RFC 3550 §12.1).
pub mod packet_type {
    /// Sender report (RFC 3550 §6.4.1).
    pub const SR: u8 = 200;
    /// Receiver report (RFC 3550 §6.4.2).
    pub const RR: u8 = 201;
    /// Source description (RFC 3550 §6.5).
    pub const SDES: u8 = 202;
    /// Goodbye (RFC 3550 §6.6).
    pub const BYE: u8 = 203;
    /// Application-defined (RFC 3550 §6.7), read as opaque.
    pub const APP: u8 = 204;
}

/// The 5 bits after the padding bit: the report count, the source count, or
/// a type's own subtype (RFC 3550 §6.4.1).
const COUNT_MASK: u8 = 0x1f;

/// The most a 5-bit count states.
pub(crate) const MAX_COUNT: usize = 31;

/// One packet of a compound RTCP packet (RFC 3550 §6.4.1): its header's
/// fields and its body, the bytes after the 4-byte header with the padding
/// removed. Every type is read this far; [`view`](Self::view) reads the
/// body of the types this crate knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RtcpPacket<'a> {
    count: u8,
    packet_type: u8,
    bytes: &'a [u8],
    body: &'a [u8],
    padding: u8,
}

/// The body of a packet, read by its type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RtcpView<'a> {
    SenderReport(SenderReport<'a>),
    ReceiverReport(ReceiverReport<'a>),
    SourceDescription(SourceDescription<'a>),
    Goodbye(Goodbye<'a>),
    /// A type this crate reads no further: APP, feedback, extended reports
    /// and any other; [`RtcpPacket::body`] holds its bytes.
    Opaque,
}

/// The packets of the compound RTCP packet `datagram`, in order (RFC 3550
/// §6.1). The first packet that cannot be read is the walk's last item, an
/// error; an empty datagram holds no packet.
pub fn packets(datagram: &[u8]) -> impl Iterator<Item = Result<RtcpPacket<'_>, RtcpError>> + '_ {
    (0..datagram.len()).scan(datagram, |rest, _| {
        if rest.is_empty() {
            return None;
        }
        match RtcpPacket::split(rest) {
            Ok((packet, tail)) => {
                *rest = tail;
                Some(Ok(packet))
            }
            Err(e) => {
                *rest = &[];
                Some(Err(e))
            }
        }
    })
}

impl<'a> RtcpPacket<'a> {
    /// The packet at the front of `rest`, and the bytes after it.
    fn split(rest: &'a [u8]) -> Result<(Self, &'a [u8]), RtcpError> {
        let start = Reader::new(rest);
        let mut r = start;
        let [b0, packet_type, l0, l1] =
            r.array().ok_or(RtcpError::ShortHeader { available: rest.len() })?;
        if b0 & VERSION_MASK != VERSION_2 {
            return Err(RtcpError::Version(version_of(b0)));
        }
        let words = u16::from_be_bytes([l0, l1]);
        let body = r
            .records::<4>(usize::from(words))
            .ok_or(RtcpError::PastEnd { words, available: r.len() })?
            .as_flattened();
        let (body, padding) = if b0 & PADDING_BIT == 0 { (body, 0) } else { unpad(body)? };
        let bytes = r.since(start);
        Ok((Self { count: b0 & COUNT_MASK, packet_type, bytes, body, padding }, r.rest()))
    }

    /// The packet as it is on the wire: the header, the body and the
    /// padding, the length field's words and one.
    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// The packet type (RFC 3550 §6.4.1, §12.1).
    pub const fn packet_type(&self) -> u8 {
        self.packet_type
    }

    /// The 5-bit field after the padding bit: the report count of an SR or
    /// RR, the source count of an SDES or BYE, a subtype for other types.
    pub const fn count(&self) -> u8 {
        self.count
    }

    /// The bytes after the header, the padding removed.
    pub const fn body(&self) -> &'a [u8] {
        self.body
    }

    /// The padding octets removed after the body, the count octet included:
    /// 0 when the P bit is clear, never 0 when it is set.
    pub const fn padding(&self) -> u8 {
        self.padding
    }

    /// The body read by the packet type, or what in it is short.
    pub fn view(&self) -> Result<RtcpView<'a>, RtcpError> {
        Ok(match self.packet_type {
            packet_type::SR => {
                RtcpView::SenderReport(report::sender_report(self.count, self.body)?)
            }
            packet_type::RR => {
                RtcpView::ReceiverReport(report::receiver_report(self.count, self.body)?)
            }
            packet_type::SDES => {
                RtcpView::SourceDescription(sdes::source_description(self.count, self.body)?)
            }
            packet_type::BYE => RtcpView::Goodbye(bye::goodbye(self.count, self.body)?),
            _ => RtcpView::Opaque,
        })
    }
}

/// `body` split into what precedes the padding and the count of padding
/// octets its last octet states, a multiple of four (RFC 3550 §6.4.1).
fn unpad(body: &[u8]) -> Result<(&[u8], u8), RtcpError> {
    let (&count, _) = body.split_last().ok_or(RtcpError::PaddingCountMissing)?;
    if count == 0 {
        return Err(RtcpError::PaddingZero);
    }
    if !count.is_multiple_of(4) {
        return Err(RtcpError::PaddingNotWords(count));
    }
    let past = RtcpError::PaddingPastEnd { count, available: body.len() };
    let kept = body.len().checked_sub(usize::from(count)).ok_or(past)?;
    let kept = body.get(..kept).ok_or(past)?;
    Ok((kept, count))
}
