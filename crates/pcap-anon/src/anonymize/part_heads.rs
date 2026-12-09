//! What a body part's head keeps. A part head speaks MIME, whose fields have
//! no compact forms: a one-letter field there is a field MIME does not
//! define, redacted in every part. A part the anonymiser does not understand
//! ([`super::bodies`]) keeps what a reader of it decides on:
//!
//! - its framing and codings whole: the media type, the content length, the
//!   transfer and content codings, the MIME version (RFC 2045 §4-§6, RFC
//!   3261 §20.12) and the content language (RFC 3261 §20.13);
//! - its disposition type and `handling` parameter (RFC 3261 §20.11, RFC
//!   5621), every other parameter name, the other values redacted;
//! - its `Content-ID` as written, for the identifier and names passes to map
//!   it with every reference that names it (RFC 2392).
//!
//! Every other field value of such a part is redacted.

use std::ops::Range;

use crate::rewrite::params;

/// The fields a part the anonymiser does not understand keeps whole.
const KEPT: &[&str] = &[
    "content-type",
    "content-length",
    "content-transfer-encoding",
    "content-encoding",
    "mime-version",
    "content-language",
];

/// The fields the identifier and names passes map rather than redact.
const MAPPED: &[&str] = &["content-id"];

/// The disposition parameter whose value is protocol (RFC 3261 §20.11).
const HANDLING: &str = "handling";

/// The spans of the value at `value` of the head field `name`, in `raw`,
/// that the rewrite redacts: in a part the anonymiser `understood`, only a
/// one-letter field's; in another, every value but what it keeps (module
/// doc).
pub(super) fn redacted(
    name: &str,
    value: Range<usize>,
    raw: &[u8],
    understood: bool,
) -> Vec<Range<usize>> {
    let name = name.to_ascii_lowercase();
    if name.len() == 1 {
        return vec![value];
    }
    if understood || KEPT.contains(&name.as_str()) || MAPPED.contains(&name.as_str()) {
        return Vec::new();
    }
    if name == "content-disposition" {
        return disposition_values(&raw[value.clone()])
            .into_iter()
            .map(|r| value.start + r.start..value.start + r.end)
            .collect();
    }
    vec![value]
}

/// The parameter values of a disposition, `handling`'s aside.
fn disposition_values(value: &[u8]) -> Vec<Range<usize>> {
    params::spanned(value)
        .params
        .into_iter()
        .filter(|p| !value[p.name.clone()].eq_ignore_ascii_case(HANDLING.as_bytes()))
        .filter_map(|p| p.value)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `value` of the field `name` as the rewrite leaves it, a redacted
    /// span shown as `#`.
    fn left(name: &str, value: &str, understood: bool) -> String {
        let mut out = value.as_bytes().to_vec();
        for span in redacted(name, 0..value.len(), value.as_bytes(), understood) {
            out[span].fill(b'#');
        }
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn a_part_not_understood_keeps_its_framing_its_disposition_and_its_content_id() {
        for (name, value) in [
            ("Content-Type", "application/vnd.example.order;version=2"),
            ("content-length", "13"),
            ("Content-Transfer-Encoding", "binary"),
            ("Content-Encoding", "identity"),
            ("MIME-Version", "1.0"),
            ("Content-Language", "fr-CA"),
            ("Content-ID", "<order1@b.zz>"),
            ("Content-Disposition", "signal;handling=optional"),
        ] {
            assert_eq!(left(name, value, false), value, "{name}");
        }
    }

    #[test]
    fn a_disposition_keeps_its_type_handling_and_parameter_names_alone() {
        assert_eq!(
            left(
                "Content-Disposition",
                "attachment; filename=\"Zorblat.vcf\";HANDLING=required;size=5550100",
                false
            ),
            "attachment; filename=#############;HANDLING=required;size=#######"
        );
    }

    #[test]
    fn another_field_of_a_part_not_understood_is_redacted_and_of_one_understood_kept() {
        assert_eq!(left("Content-Description", "Zorblat", false), "#######");
        assert_eq!(left("X-Note", "Zorblat", false), "#######");
        assert_eq!(left("Content-Description", "Zorblat", true), "Zorblat");
    }

    #[test]
    fn a_one_letter_field_is_no_compact_form_in_a_part_head() {
        assert_eq!(left("l", "5550100", true), "#######");
        assert_eq!(left("c", "application/sdp", false), "###############");
    }
}
