//! The vocabulary of a MIME part head (RFC 2045 §3, §9; RFC 2046 §5.1): a
//! field name is compared in full, case aside. SIP's compact forms (RFC 3261
//! §7.3.3) are no part of it: `c` in a part head is a field named `c`, never
//! a `Content-Type`.
//!
//! A part field shares SIP's grammar only where both define the field: the
//! entity headers (`MIME-Version` and the `Content-` fields SIP knows) spelled
//! in full. Any other field is opaque, read and written as stated and never
//! interpreted: a `token` name, a value holding no control byte, one line
//! within the datagram.

use crate::header::HeaderName;
use crate::parser::SipParserLimits;
use crate::write_check::{self, WriteRefusal};

/// A field a part states at most once: a second statement would leave the
/// part with no one reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SingleField {
    ContentType,
    ContentDisposition,
    ContentTransferEncoding,
    ContentId,
    /// The content's length in bytes, which a part states only as its
    /// framing gives it ([`PartHead`](super::PartHead)).
    ContentLength,
}

impl SingleField {
    pub(super) const ALL: [SingleField; 5] = [
        SingleField::ContentType,
        SingleField::ContentDisposition,
        SingleField::ContentTransferEncoding,
        SingleField::ContentId,
        SingleField::ContentLength,
    ];

    /// The field's name in full.
    pub fn name(self) -> &'static str {
        match self {
            SingleField::ContentType => "Content-Type",
            SingleField::ContentDisposition => "Content-Disposition",
            SingleField::ContentTransferEncoding => "Content-Transfer-Encoding",
            SingleField::ContentId => "Content-ID",
            SingleField::ContentLength => "Content-Length",
        }
    }

    /// Whether the part field `name` is this field, case aside.
    pub fn is(self, name: &str) -> bool {
        name.eq_ignore_ascii_case(self.name())
    }
}

/// The message's own field (RFC 2045 §4): a part never states it for the
/// message it rides in.
const MIME_VERSION: &str = "MIME-Version";

/// Whether the part field `name` is a `Content-` field (RFC 2045 §9), a
/// statement about the part's content.
pub(super) fn is_content_field(name: &str) -> bool {
    const CONTENT: &[u8] = b"content-";
    let bytes = name.as_bytes();
    bytes.len() > CONTENT.len()
        && bytes.get(..CONTENT.len()).is_some_and(|head| head.eq_ignore_ascii_case(CONTENT))
}

/// The header whose grammar the part field `name` takes: one SIP and MIME
/// both define, spelled in full; `None` for an opaque field.
fn shared_grammar(name: &str) -> Option<HeaderName> {
    let known = HeaderName::known(name)?;
    let in_full = known.as_wire_str().eq_ignore_ascii_case(name);
    let entity = name.eq_ignore_ascii_case(MIME_VERSION) || is_content_field(name);
    (in_full && entity).then_some(known)
}

/// Why the part field `name: value` cannot be read or written whole: a name
/// that is no `token`, a value holding a control byte, a line past the
/// datagram, or a shared field off its grammar ([`shared_grammar`]).
pub(super) fn field_refusal(name: &str, value: &str) -> Result<(), WriteRefusal> {
    let max_length = SipParserLimits::DEFAULT.max_header_length;
    write_check::line_read_as(name, shared_grammar(name).as_ref(), value, max_length)
}

/// Whether a field `name` rides with a part a writer rebuilds: every field
/// but `MIME-Version`, the message's own, and `Content-Length`, which a
/// framing that may lift the part to be the message body states for itself.
pub(super) fn rides_with_a_part(name: &str) -> bool {
    !name.eq_ignore_ascii_case(MIME_VERSION) && !SingleField::ContentLength.is(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 2045 §3: a part field name is compared in full; a SIP compact
    /// form is an opaque field, held to no SIP grammar.
    #[test]
    fn a_compact_form_is_an_opaque_field() {
        assert_eq!(shared_grammar("Content-Type"), Some(HeaderName::ContentType));
        assert_eq!(shared_grammar("content-type"), Some(HeaderName::ContentType));
        for opaque in ["c", "e", "l", "m", "Via", "Require", "Content-ID", "X-A"] {
            assert_eq!(shared_grammar(opaque), None, "{opaque}");
        }
        assert!(field_refusal("c", "not a media type").is_ok());
        assert!(field_refusal("Content-Type", "not a media type").is_err());
        assert!(field_refusal("Require", ",,").is_ok(), "a SIP-only grammar is not a part's");
        assert!(field_refusal("l", "x").is_ok());
        assert!(field_refusal("Content-Length", "x").is_err());
    }

    #[test]
    fn a_rebuilt_part_keeps_every_field_but_the_messages() {
        assert!(!rides_with_a_part("mime-version") && !rides_with_a_part("content-length"));
        for kept in ["Content-ID", "c", "l", "Via", "X-A"] {
            assert!(rides_with_a_part(kept), "{kept}");
        }
    }
}
