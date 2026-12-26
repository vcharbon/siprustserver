//! The session description a request must have processed under a disposition
//! the stack does not serve for one (RFC 3261 §8.2.3, §20.11, RFC 5621 §8.4).
//! Only a non-empty `application/sdp` body or part is held to it: any other
//! body is content the stack relays unread, whatever its disposition.

use bounds::Depth;

use crate::header::{ContentDisposition, HeaderValue, MediaType, ParamValue};
use crate::sip_str::SipStr;

use super::value::MAX_DEPTH;
use super::{Multipart, SingleField};

/// The disposition types the stack serves a session description under in a
/// request that may offer or answer: the session's own, and the two whose
/// description it relays as written, RFC 3959's and RFC 5621 §9.4's.
const SERVED: [&str; 3] = ["session", "early-session", "by-reference"];

/// The disposition type, none of [`SERVED`], under which the body `content`
/// typed `media` and disposed `disposition` requires a session description to
/// be processed, `None` where it requires none. `framed` is the body
/// read when it is `multipart/…`: its parts are held to the rule unless the body, or the part
/// framing them, is optional or an `alternative`, whose parts' own handling
/// is ignored (RFC 5621 §8.2, §8.3).
pub(crate) fn unserved_required(
    media: &MediaType,
    disposition: Option<&str>,
    content: &[u8],
    framed: Option<&Multipart>,
) -> Option<String> {
    required_at(media, disposition, content, framed, &Depth::new(MAX_DEPTH))
}

/// [`unserved_required`] of a body or part `depth` levels down.
fn required_at(
    media: &MediaType,
    disposition: Option<&str>,
    content: &[u8],
    framed: Option<&Multipart>,
    depth: &Depth,
) -> Option<String> {
    let stated = disposition.and_then(|text| ContentDisposition::parse(&SipStr::owned(text)).ok());
    if stated.as_ref().is_some_and(is_optional) {
        return None;
    }
    let Some(multipart) = framed else {
        let stated = stated.filter(|_| media.is_sdp() && !content.is_empty())?;
        return (!SERVED.iter().any(|served| stated.is(served)))
            .then(|| stated.token().to_string());
    };
    if media.subtype().eq_ignore_ascii_case("alternative") {
        return None;
    }
    let inner = depth.descend().ok()?;
    multipart.parts().iter().find_map(|part| {
        let disposition = part.head().get(SingleField::ContentDisposition);
        required_at(part.media(), disposition, part.content(), part.nested(), &inner)
    })
}

/// Whether `disposition` states `handling=optional`; `required` is assumed
/// of any other (RFC 3261 §20.11).
fn is_optional(disposition: &ContentDisposition) -> bool {
    let handling = disposition.param("handling").and_then(ParamValue::as_str);
    handling.is_some_and(|value| value.eq_ignore_ascii_case("optional"))
}
