//! The RTP packet written (RFC 3550 §5.1, §5.3.1) into a caller's buffer:
//! version 2, the padding the header states.

use crate::ids::{PayloadType, Ssrc};
use crate::out::{Out, WriteError};
use crate::rtp::{Extension, EXTENSION_BIT, FIXED_HEADER_LEN, MARKER_BIT, PADDING_BIT, VERSION_2};
use crate::serial::{Seq, Timestamp};

/// The most CSRCs the 4-bit CSRC count states (RFC 3550 §5.1).
const MAX_CSRCS: u8 = 15;

/// The header of an RTP packet to write: the fixed header's fields, up to
/// 15 CSRCs, a header extension whose body is whole 32-bit words, and the
/// padding after the payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RtpHeader<'c> {
    pub marker: bool,
    pub payload_type: PayloadType,
    pub seq: Seq,
    pub timestamp: Timestamp,
    pub ssrc: Ssrc,
    pub csrcs: &'c [Ssrc],
    pub extension: Option<Extension<'c>>,
    /// The padding octets after the payload, the count octet included
    /// (RFC 3550 §5.1): 0 for none and the P bit clear; otherwise the P bit
    /// set, null octets, and the count last.
    pub padding: u8,
}

impl RtpHeader<'_> {
    /// The packet of this header and `payload` written at the front of
    /// `buf`; its length, or why it does not fit or cannot be stated.
    pub fn write(&self, payload: &[u8], buf: &mut [u8]) -> Result<usize, WriteError> {
        let count = u8::try_from(self.csrcs.len())
            .ok()
            .filter(|n| *n <= MAX_CSRCS)
            .ok_or(WriteError::TooManyCsrcs(self.csrcs.len()))?;
        let extension = self.extension.map(extension_words).transpose()?;
        let needed = FIXED_HEADER_LEN
            .saturating_add(self.csrcs.len().saturating_mul(4))
            .saturating_add(self.extension.map_or(0, |e| e.body.len().saturating_add(4)))
            .saturating_add(payload.len())
            .saturating_add(usize::from(self.padding));
        let mut out = Out::sized(buf, needed)?;
        let x = if extension.is_some() { EXTENSION_BIT } else { 0 };
        let p = if self.padding == 0 { 0 } else { PADDING_BIT };
        out.u8(VERSION_2 | p | x | count)?;
        out.u8(if self.marker { MARKER_BIT } else { 0 } | self.payload_type.get())?;
        out.u16(self.seq.get())?;
        out.u32(self.timestamp.get())?;
        out.u32(self.ssrc.get())?;
        for csrc in self.csrcs {
            out.u32(csrc.get())?;
        }
        if let Some((e, words)) = extension {
            out.u16(e.profile)?;
            out.u16(words)?;
            out.bytes(e.body)?;
        }
        out.bytes(payload)?;
        if let Some(nulls) = self.padding.checked_sub(1) {
            out.zeros(usize::from(nulls))?;
            out.u8(self.padding)?;
        }
        out.finish()
    }
}

/// `e` with its length in 32-bit words (RFC 3550 §5.3.1).
fn extension_words(e: Extension<'_>) -> Result<(Extension<'_>, u16), WriteError> {
    let refused = WriteError::ExtensionLength(e.body.len());
    if !e.body.len().is_multiple_of(4) {
        return Err(refused);
    }
    let words = u16::try_from(e.body.len() / 4).map_err(|_| refused)?;
    Ok((e, words))
}
