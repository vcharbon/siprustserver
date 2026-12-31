//! The RTP packet read (RFC 3550 §5.1, §5.3.1): a view that borrows the
//! datagram, each length checked against it before it is used.

use crate::cursor::Reader;
use crate::ids::{PayloadType, Ssrc};
use crate::serial::{Seq, Timestamp};

/// The bytes of the fixed header (RFC 3550 §5.1).
pub const FIXED_HEADER_LEN: usize = 12;

/// The version field of RTP and RTCP, 2, in the two high bits of the first
/// octet (RFC 3550 §5.1, §6.4.1).
pub(crate) const VERSION_2: u8 = 0x80;
pub(crate) const VERSION_MASK: u8 = 0xc0;
pub(crate) const PADDING_BIT: u8 = 0x20;
pub(crate) const EXTENSION_BIT: u8 = 0x10;
pub(crate) const CSRC_COUNT_MASK: u8 = 0x0f;
pub(crate) const MARKER_BIT: u8 = 0x80;

/// The version a first octet states, `0..=3`.
pub(crate) const fn version_of(octet: u8) -> u8 {
    (octet & VERSION_MASK) >> 6
}

/// Why a datagram is not an RTP packet this view reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RtpError {
    #[error("{len} bytes, short of the 12 of the fixed header (RFC 3550 §5.1)")]
    ShortHeader { len: usize },
    #[error("version {0}, not 2 (RFC 3550 §5.1)")]
    Version(u8),
    #[error("{count} CSRCs stated, {available} bytes after the fixed header (RFC 3550 §5.1)")]
    CsrcPastEnd { count: u8, available: usize },
    #[error(
        "the extension bit set, {available} bytes left for the 4 of its header (RFC 3550 §5.3.1)"
    )]
    ExtensionHeaderPastEnd { available: usize },
    #[error("a header extension of {words} words, {available} bytes left (RFC 3550 §5.3.1)")]
    ExtensionPastEnd { words: u16, available: usize },
    #[error("the padding bit set, no byte left for the padding count (RFC 3550 §5.1)")]
    PaddingCountMissing,
    #[error("a padding count of 0, which counts its own octet at least (RFC 3550 §5.1)")]
    PaddingZero,
    #[error("a padding count of {count}, {available} bytes after the header (RFC 3550 §5.1)")]
    PaddingPastEnd { count: u8, available: usize },
}

/// A header extension (RFC 3550 §5.3.1): the profile's 16 bits and the
/// body its length states, whole 32-bit words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extension<'a> {
    pub profile: u16,
    pub body: &'a [u8],
}

/// An RTP packet of version 2 (RFC 3550 §5.1), read from a datagram it
/// borrows: the fixed header, the CSRC list, the header extension when the
/// X bit is set, and the payload with the padding removed when the P bit
/// is set. The view holds every byte of the datagram: header, payload and
/// padding add up to its length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RtpPacket<'a> {
    header: &'a [u8],
    marker: bool,
    payload_type: PayloadType,
    seq: Seq,
    timestamp: Timestamp,
    ssrc: Ssrc,
    csrcs: &'a [[u8; 4]],
    extension: Option<Extension<'a>>,
    payload: &'a [u8],
    padding: u8,
}

impl<'a> RtpPacket<'a> {
    /// The packet `datagram` holds, or what in it is short or inconsistent.
    ///
    /// A padding that takes every byte after the header, or a header
    /// extension that ends the datagram, leaves an empty payload, and the
    /// packet is read: RFC 3550 appendix A.1 asks both to leave bytes after
    /// them, and this reader departs from it, since such packets are real
    /// traffic (a padding-only packet probes or keeps a path alive).
    pub fn parse(datagram: &'a [u8]) -> Result<Self, RtpError> {
        let opaque = Self::parse_opaque(datagram)?;
        if !opaque.states_padding() {
            return Ok(opaque);
        }
        let (payload, padding) = unpad(opaque.payload)?;
        Ok(Self { payload, padding, ..opaque })
    }

    /// The packet `datagram` holds with every byte after the header as its
    /// payload, the P bit read by nothing and [`padding`](Self::padding) 0:
    /// the view of a packet whose padding count is encrypted with its payload
    /// (RFC 3711 §3.1), or is not the reader's to interpret.
    pub fn parse_opaque(datagram: &'a [u8]) -> Result<Self, RtpError> {
        let start = Reader::new(datagram);
        let mut r = start;
        let fixed: [u8; FIXED_HEADER_LEN] =
            r.array().ok_or(RtpError::ShortHeader { len: datagram.len() })?;
        let [b0, b1, s0, s1, t0, t1, t2, t3, x0, x1, x2, x3] = fixed;
        if b0 & VERSION_MASK != VERSION_2 {
            return Err(RtpError::Version(version_of(b0)));
        }
        let count = b0 & CSRC_COUNT_MASK;
        let csrcs = r
            .records::<4>(usize::from(count))
            .ok_or(RtpError::CsrcPastEnd { count, available: r.len() })?;
        let extension = if b0 & EXTENSION_BIT == 0 { None } else { Some(extension(&mut r)?) };
        Ok(Self {
            header: r.since(start),
            marker: b1 & MARKER_BIT != 0,
            payload_type: PayloadType::of_low_bits(b1),
            seq: Seq::new(u16::from_be_bytes([s0, s1])),
            timestamp: Timestamp::new(u32::from_be_bytes([t0, t1, t2, t3])),
            ssrc: Ssrc::new(u32::from_be_bytes([x0, x1, x2, x3])),
            csrcs,
            extension,
            payload: r.rest(),
            padding: 0,
        })
    }

    /// The header as it is on the wire, every byte before the payload: the
    /// fixed header, the CSRC list and the header extension.
    pub const fn header(&self) -> &'a [u8] {
        self.header
    }

    /// The bytes of [`header`](Self::header): 12, 4 per CSRC, and the
    /// extension's 4 and its body when the X bit is set.
    pub const fn header_len(&self) -> usize {
        self.header.len()
    }

    /// Whether the P bit is set.
    fn states_padding(&self) -> bool {
        self.header.first().is_some_and(|b0| b0 & PADDING_BIT != 0)
    }

    pub const fn marker(&self) -> bool {
        self.marker
    }

    pub const fn payload_type(&self) -> PayloadType {
        self.payload_type
    }

    pub const fn seq(&self) -> Seq {
        self.seq
    }

    pub const fn timestamp(&self) -> Timestamp {
        self.timestamp
    }

    pub const fn ssrc(&self) -> Ssrc {
        self.ssrc
    }

    /// The contributing sources, in header order (RFC 3550 §5.1).
    pub fn csrcs(&self) -> impl ExactSizeIterator<Item = Ssrc> + 'a {
        self.csrcs.iter().map(|b| Ssrc::new(u32::from_be_bytes(*b)))
    }

    /// The header extension, present when the X bit is set.
    pub const fn extension(&self) -> Option<Extension<'a>> {
        self.extension
    }

    /// The payload, its padding removed.
    pub const fn payload(&self) -> &'a [u8] {
        self.payload
    }

    /// The padding octets removed after the payload, the count octet
    /// included: 0 when the P bit is clear, never 0 when it is set.
    pub const fn padding(&self) -> u8 {
        self.padding
    }
}

/// The header extension at the front of `r` (RFC 3550 §5.3.1).
fn extension<'a>(r: &mut Reader<'a>) -> Result<Extension<'a>, RtpError> {
    let available = r.len();
    let [p0, p1, l0, l1] = r.array().ok_or(RtpError::ExtensionHeaderPastEnd { available })?;
    let words = u16::from_be_bytes([l0, l1]);
    let body = r
        .records::<4>(usize::from(words))
        .ok_or(RtpError::ExtensionPastEnd { words, available: r.len() })?;
    Ok(Extension { profile: u16::from_be_bytes([p0, p1]), body: body.as_flattened() })
}

/// `rest` split into the payload and the count of padding octets its last
/// octet states (RFC 3550 §5.1).
fn unpad(rest: &[u8]) -> Result<(&[u8], u8), RtpError> {
    let (&count, _) = rest.split_last().ok_or(RtpError::PaddingCountMissing)?;
    if count == 0 {
        return Err(RtpError::PaddingZero);
    }
    let past = RtpError::PaddingPastEnd { count, available: rest.len() };
    let kept = rest.len().checked_sub(usize::from(count)).ok_or(past)?;
    let payload = rest.get(..kept).ok_or(past)?;
    Ok((payload, count))
}
