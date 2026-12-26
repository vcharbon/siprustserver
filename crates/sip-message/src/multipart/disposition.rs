//! The session description a request must have processed under a disposition
//! the stack does not know (RFC 3261 §8.2.3, §20.11, RFC 5621 §8.1). Only an
//! `application/sdp` body or part is held to it: any other body is content
//! the stack relays unread, whatever its disposition.

use bounds::Depth;

use crate::header::{ContentDisposition, HeaderValue, MediaType, ParamValue};
use crate::sip_str::SipStr;

use super::value::MAX_DEPTH;
use super::{Multipart, SingleField};

/// The disposition types the stack knows: those registered for mail and SIP
/// bodies (IANA, Mail Content Disposition Values). A description under one
/// other than `session` is relayed as written.
const KNOWN: [&str; 16] = [
    "session",
    "early-session",
    "render",
    "signal",
    "icon",
    "alert",
    "info-package",
    "by-reference",
    "recipient-list",
    "recipient-list-history",
    "recording-session",
    "aib",
    "notification",
    "inline",
    "attachment",
    "form-data",
];

/// The unknown disposition type under which the body typed `media` and
/// disposed `disposition` requires a session description to be processed,
/// `None` where it requires none. `framed` is the body read when it is
/// `multipart/…`: its parts are held to the rule unless the body, or the part
/// framing them, is optional or an `alternative`, whose parts' own handling
/// is ignored (RFC 5621 §8.2, §8.3).
pub(crate) fn unknown_required(
    media: &MediaType,
    disposition: Option<&str>,
    framed: Option<&Multipart>,
) -> Option<String> {
    required_at(media, disposition, framed, &Depth::new(MAX_DEPTH))
}

/// [`unknown_required`] of a body or part `depth` levels down.
fn required_at(
    media: &MediaType,
    disposition: Option<&str>,
    framed: Option<&Multipart>,
    depth: &Depth,
) -> Option<String> {
    let stated = disposition.and_then(|text| ContentDisposition::parse(&SipStr::owned(text)).ok());
    if stated.as_ref().is_some_and(is_optional) {
        return None;
    }
    let Some(multipart) = framed else {
        let stated = stated.filter(|_| media.is_sdp())?;
        return (!KNOWN.iter().any(|known| stated.is(known))).then(|| stated.token().to_string());
    };
    if media.subtype().eq_ignore_ascii_case("alternative") {
        return None;
    }
    let inner = depth.descend().ok()?;
    multipart.parts().iter().find_map(|part| {
        let disposition = part.head().get(SingleField::ContentDisposition);
        required_at(part.media(), disposition, part.nested(), &inner)
    })
}

/// Whether `disposition` states `handling=optional`; `required` is assumed
/// of any other (RFC 3261 §20.11).
fn is_optional(disposition: &ContentDisposition) -> bool {
    let handling = disposition.param("handling").and_then(ParamValue::as_str);
    handling.is_some_and(|value| value.eq_ignore_ascii_case("optional"))
}
