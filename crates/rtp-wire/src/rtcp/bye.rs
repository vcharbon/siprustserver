//! The goodbye packet (RFC 3550 §6.6): the sources leaving and, when bytes
//! follow them, the reason's length octet and text, then null octets only
//! to the end of the body.

use crate::cursor::Reader;
use crate::ids::Ssrc;
use crate::rtcp::{packet_type, RtcpError};

/// The body of a BYE packet, borrowed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Goodbye<'a> {
    sources: &'a [[u8; 4]],
    reason: Option<&'a [u8]>,
}

impl<'a> Goodbye<'a> {
    /// The sources leaving, as many as the source count states.
    pub fn sources(&self) -> impl ExactSizeIterator<Item = Ssrc> + 'a {
        self.sources.iter().map(|b| Ssrc::new(u32::from_be_bytes(*b)))
    }

    /// The reason for leaving, as received: text a sender encodes in
    /// UTF-8. `None` when no byte follows the sources; the null padding
    /// after a reason is not part of it.
    pub const fn reason(&self) -> Option<&'a [u8]> {
        self.reason
    }
}

/// The BYE body `body` with `count` sources, and null octets only after
/// the reason.
pub(crate) fn goodbye(count: u8, body: &[u8]) -> Result<Goodbye<'_>, RtcpError> {
    let mut r = Reader::new(body);
    let sources = r
        .records::<4>(usize::from(count))
        .ok_or(RtcpError::ByeSourcesPastEnd { count, available: body.len() })?;
    let reason = match r.u8() {
        None => None,
        Some(length) => Some(
            r.take(usize::from(length))
                .ok_or(RtcpError::ByeReasonPastEnd { length, available: r.len() })?,
        ),
    };
    if !r.null_to_end() {
        return Err(RtcpError::TrailingBytes { packet_type: packet_type::BYE, available: r.len() });
    }
    Ok(Goodbye { sources, reason })
}
