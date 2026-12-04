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
use crate::types::{SipRequest, SipResponse};

/// The direction `resp`'s `P-Early-Media` states for the description's
/// media line `media_line` (from 0): the directions of its `em-param`s in
/// order, one a media line, compared case-insensitively (RFC 3261 §7.3.1),
/// another token (`gated`, `supported`) no media line's. `None` where `resp`
/// carries no such header, or states no direction for that line.
pub fn early_media(resp: &SipResponse, media_line: usize) -> Option<SdpDirection> {
    nth_direction(resp.raw(HeaderName::PEarlyMedia), media_line)
}

/// [`early_media`] of a request: an UPDATE in an early dialog may state it
/// (RFC 5009 §8).
pub fn early_media_of_request(req: &SipRequest, media_line: usize) -> Option<SdpDirection> {
    nth_direction(req.raw(HeaderName::PEarlyMedia), media_line)
}

/// [`early_media`] of the media line `media_line`, read from the raw
/// datagram `raw` of a response or a request, for the tooling that reads a
/// capture.
#[cfg(feature = "sniff")]
pub fn early_media_in(raw: &[u8], media_line: usize) -> Option<SdpDirection> {
    let lines = crate::sniff::header_values(raw, HeaderName::PEarlyMedia.as_wire_str());
    nth_direction(lines.iter().map(String::as_str), media_line)
}

/// The `n`th direction the `em-param` lists `lines` state, every line one
/// list (RFC 3261 §7.3.1).
fn nth_direction<'a>(lines: impl Iterator<Item = &'a str>, n: usize) -> Option<SdpDirection> {
    lines.flat_map(|line| line.split(',')).map(crate::whitespace::trim).filter_map(direction).nth(n)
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
