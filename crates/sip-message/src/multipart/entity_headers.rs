//! Which header fields describe a body (RFC 2045 §9) and which of them ride
//! with a part, by name.

use crate::header::{HeaderClass, HeaderName};
use crate::whitespace;

use super::SingleField;

/// Whether `name` is a MIME entity header (RFC 2045 §9: `MIME-Version` and every
/// `Content-` field) — a statement about the body the message carries, which
/// rides only with that body.
pub fn is_entity_header(name: &str) -> bool {
    const CONTENT: &[u8] = b"content-";
    let name = whitespace::trim(name);
    let bytes = name.as_bytes();
    name.eq_ignore_ascii_case("MIME-Version")
        || (bytes.len() > CONTENT.len()
            && bytes.get(..CONTENT.len()).is_some_and(|head| head.eq_ignore_ascii_case(CONTENT)))
}

/// The message's entity headers that describe a bare body as one part: every
/// `Content-` field but `Content-Type` and `Content-Length`.
pub(super) fn describing_entity_headers(
    entity_headers: &[(String, String)],
) -> Vec<(String, String)> {
    entity_headers
        .iter()
        .filter(|(name, _)| {
            let name = whitespace::trim(name);
            is_entity_header(name)
                && !is_content_type(name)
                && !name.eq_ignore_ascii_case("Content-Length")
                && !name.eq_ignore_ascii_case("MIME-Version")
        })
        .cloned()
        .collect()
}

/// Whether `name` is `Content-Type`, case aside.
pub(super) fn is_content_type(name: &str) -> bool {
    name.eq_ignore_ascii_case(SingleField::ContentType.name())
}

/// Whether a part's header `name` rides with it: `MIME-Version` (the
/// message's own) and structural headers such as `Content-Length` (RFC 3261
/// §20.14, the message's framing) never do.
pub(super) fn rides_with_a_part(name: &str) -> bool {
    !name.eq_ignore_ascii_case("MIME-Version")
        && HeaderName::class_of(name) != HeaderClass::Structural
}
