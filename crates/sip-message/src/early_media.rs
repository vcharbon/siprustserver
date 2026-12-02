//! The early media a provisional response states (RFC 5009): which way the
//! network lets media flow before the answer, read from `P-Early-Media`.
//!
//! The header lists one `em-param` a media line, in the order of the
//! description's `m=` lines (RFC 5009 §8): a direction (`sendrecv`,
//! `sendonly`, `recvonly`, `inactive`) or another token (`gated`,
//! `supported`, an extension). Every line of the header is one list (RFC 3261
//! §7.3.1). A direction is stated from the view of the side that sent the
//! response: `sendonly` lets media flow toward the receiver of the response
//! only.

use crate::header::HeaderName;
use crate::sdp_doc::SdpDirection;
use crate::types::SipResponse;

/// The direction `resp`'s `P-Early-Media` states for its first media line:
/// the first direction among its `em-param`s, compared case-insensitively
/// (RFC 3261 §7.3.1). `None` where `resp` carries no such header, or one that
/// lists no direction.
pub fn early_media(resp: &SipResponse) -> Option<SdpDirection> {
    resp.raw(HeaderName::PEarlyMedia).find_map(first_direction)
}

/// [`early_media`] read from the raw datagram `raw`, for the tooling that
/// reads a capture.
#[cfg(feature = "sniff")]
pub fn early_media_in(raw: &[u8]) -> Option<SdpDirection> {
    let lines = crate::sniff::header_values(raw, HeaderName::PEarlyMedia.as_wire_str());
    lines.iter().find_map(|line| first_direction(line))
}

/// The first direction the `em-param` list `value` states.
fn first_direction(value: &str) -> Option<SdpDirection> {
    value.split(',').map(crate::whitespace::trim).find_map(direction)
}

/// The direction `param` names, as RFC 5009 §8 spells it.
fn direction(param: &str) -> Option<SdpDirection> {
    [SdpDirection::SendRecv, SdpDirection::SendOnly, SdpDirection::RecvOnly, SdpDirection::Inactive]
        .into_iter()
        .find(|d| d.token().eq_ignore_ascii_case(param))
}

#[cfg(test)]
#[path = "early_media/tests.rs"]
mod tests;
