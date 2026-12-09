//! The entity headers of a SIP message (RFC 3261 §7.4, RFC 2045 §9), by SIP
//! name: a compact form names its header (RFC 3261 §7.3.3). A part head's
//! fields are MIME's, read by their names in full ([`super::mime_names`]); a
//! message header that becomes a part field is named in full there.

use crate::header::HeaderName;
use crate::whitespace;

use super::mime_names;

/// Whether the SIP header `name` is a MIME entity header (RFC 2045 §9:
/// `MIME-Version` and every `Content-` field), a compact form counted as the
/// header it names: a statement about the body the message carries, which
/// rides only with that body.
pub fn is_entity_header(name: &str) -> bool {
    let name = whitespace::trim(name);
    let known = HeaderName::known(name);
    let name = known.as_ref().map_or(name, HeaderName::as_wire_str);
    HeaderName::MimeVersion.matches(name) || mime_names::is_content_field(name)
}

/// The message's entity headers that describe a bare body as one part, each
/// named in full: every `Content-` field but `Content-Type` and
/// `Content-Length`.
pub(super) fn describing_entity_headers(
    entity_headers: &[(String, String)],
) -> Vec<(String, String)> {
    let own = [HeaderName::ContentType, HeaderName::ContentLength, HeaderName::MimeVersion];
    entity_headers
        .iter()
        .map(|(name, value)| (whitespace::trim(name), value))
        .filter(|&(name, _)| is_entity_header(name) && !own.iter().any(|h| h.matches(name)))
        .map(|(name, value)| (in_full(name), value.clone()))
        .collect()
}

/// The SIP header `name` named in full: a compact form by the header it
/// names.
fn in_full(name: &str) -> String {
    HeaderName::known(name).map_or_else(|| name.to_string(), |known| known.as_wire_str().into())
}

/// The values of the `header` lines among a message's `entity_headers`, in
/// order.
pub(super) fn values_of<'a>(
    entity_headers: &'a [(String, String)],
    header: &'a HeaderName,
) -> impl Iterator<Item = &'a str> + 'a {
    let named =
        entity_headers.iter().filter(move |(name, _)| header.matches(whitespace::trim(name)));
    named.map(|(_, value)| value.as_str())
}

/// The `Content-Disposition` value among a message's `entity_headers`.
pub(super) fn disposition_of(entity_headers: &[(String, String)]) -> Option<&str> {
    values_of(entity_headers, &HeaderName::ContentDisposition).next()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(names: &[&str]) -> Vec<(String, String)> {
        names.iter().map(|name| (name.to_string(), "v".to_string())).collect()
    }

    /// RFC 3261 §7.3.3: on a message a compact form is its header.
    #[test]
    fn a_compact_form_is_the_entity_header_it_names() {
        for entity in ["e", "c", "l", "Content-Disposition", "content-x", "mime-version"] {
            assert!(is_entity_header(entity), "{entity}");
        }
        for other in ["v", "m", "Via", "Contentx", "Content-"] {
            assert!(!is_entity_header(other), "{other}");
        }
        let described = describing_entity_headers(&pairs(&["c", "e", "l", "Content-ID", "v"]));
        let names: Vec<&str> = described.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["Content-Encoding", "Content-ID"], "named in full as part fields");
        let lines = [("e".to_string(), "gzip".to_string())];
        assert_eq!(values_of(&lines, &HeaderName::ContentEncoding).collect::<Vec<_>>(), ["gzip"]);
    }
}
