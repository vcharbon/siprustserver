//! What an entity field keeps: the words a reader of the body decides on,
//! one projection the rewrite keeps ([`redacted`]) and the framing check
//! compares ([`decides`]). A part head speaks MIME, whose fields have no
//! compact forms: a one-letter field there keeps nothing.
//!
//! - The media type, the content length and the codings are kept whole
//!   (RFC 2045 §5-§6, RFC 3261 §20.12, §20.14).
//! - A MIME version keeps its `digits.digits`, a comment redacted
//!   (RFC 2045 §4).
//! - A language keeps each tag of a primary language, a script and a region
//!   alone (RFC 3261 §20.13, RFC 5646 §2.1); a private-use or extension tag
//!   is redacted.
//! - A disposition keeps a registered type, each registered parameter name
//!   and a `handling` of `required` or `optional` (RFC 3261 §20.11, RFC
//!   2183, RFC 5621); an unknown name and every other value are redacted.
//! - A `Content-ID` is left for the message-id and names passes, which map
//!   it with every reference that names it (RFC 2392).
//!
//! In a part the anonymiser does not understand ([`super::bodies`]), every
//! other field value is redacted. In the message head and an understood
//! part, the other fields are the identity passes'.

use std::ops::Range;

use crate::rewrite::params;

/// The fields kept whole.
const WHOLE: &[&str] =
    &["content-type", "content-length", "content-transfer-encoding", "content-encoding"];

/// The fields the message-id and names passes map rather than redact.
const MAPPED: &[&str] = &["content-id"];

/// The fields that keep only their registered words, in every head.
pub(crate) const PROJECTED: &[&str] = &["mime-version", "content-language", "content-disposition"];

/// The disposition types SIP and MIME register: RFC 2183, RFC 3261 §20.11,
/// RFC 3204, RFC 3893, RFC 3959, RFC 4483, RFC 5363, RFC 5364, RFC 6086,
/// RFC 7578.
const DISPOSITION_TYPES: &[&str] = &[
    "inline",
    "attachment",
    "session",
    "render",
    "icon",
    "alert",
    "signal",
    "aib",
    "early-session",
    "by-reference",
    "recipient-list",
    "recipient-list-history",
    "info-package",
    "form-data",
];

/// The disposition parameters SIP and MIME register (RFC 2183, RFC 3261
/// §20.11, RFC 7578).
const DISPOSITION_PARAMS: &[&str] =
    &["handling", "filename", "creation-date", "modification-date", "read-date", "size", "name"];

/// The `handling` values (RFC 3261 §20.11).
const HANDLINGS: &[&str] = &["required", "optional"];

/// What a field's value keeps.
enum Keep {
    Whole,
    Mapped,
    Spans(Vec<Range<usize>>),
    Nothing,
}

/// What the field `name` keeps of `value` (module doc).
fn keep(name: &str, value: &[u8]) -> Keep {
    let name = name.to_ascii_lowercase();
    match name.as_str() {
        n if n.len() == 1 => Keep::Nothing,
        n if WHOLE.contains(&n) => Keep::Whole,
        n if MAPPED.contains(&n) => Keep::Mapped,
        "mime-version" => Keep::Spans(version(value).into_iter().collect()),
        "content-language" => Keep::Spans(languages(value)),
        "content-disposition" => Keep::Spans(disposition(value)),
        _ => Keep::Nothing,
    }
}

/// The spans of the value at `value` of the field `name`, in `raw`, that the
/// rewrite redacts: in a part the anonymiser does not understand, every byte
/// the field does not keep; in the message head and an understood part
/// (`understood`), those of a one-letter field and of a [`PROJECTED`] one.
pub(super) fn redacted(
    name: &str,
    value: Range<usize>,
    raw: &[u8],
    understood: bool,
) -> Vec<Range<usize>> {
    let projected = PROJECTED.iter().any(|p| p.eq_ignore_ascii_case(name));
    match keep(name, &raw[value.clone()]) {
        Keep::Whole | Keep::Mapped => Vec::new(),
        Keep::Nothing if understood && name.len() > 1 => Vec::new(),
        Keep::Nothing => vec![value],
        Keep::Spans(_) if understood && !projected => Vec::new(),
        Keep::Spans(kept) => outside(value, &kept),
    }
}

/// What a reader decides on in the field `name` of value `value`, for the
/// framing check; `None` for a field it decides nothing on. A media type
/// gives its `type/subtype` and its `charset`, `type`, `version` and `base`
/// (RFC 3204) values; its `boundary` is the body's to frame, and a body that
/// still reads has the parts it had.
pub(crate) fn decides(name: &str, value: &[u8]) -> Option<Vec<u8>> {
    if name.eq_ignore_ascii_case("content-type") || name.eq_ignore_ascii_case("c") {
        let read = params::spanned(value);
        let mut out = value[read.lead.clone()].to_vec();
        for p in ["charset", "type", "version", "base"] {
            out.push(0);
            out.extend(read.value_of(value, p).map_or(&[][..], |r| &value[r]));
        }
        return Some(out);
    }
    match keep(name, value) {
        Keep::Whole => Some(value.trim_ascii().to_vec()),
        Keep::Spans(kept) => {
            Some(kept.into_iter().flat_map(|r| [&value[r], &[0][..]].concat()).collect())
        }
        Keep::Mapped | Keep::Nothing => None,
    }
}

/// The spans of `value` (absolute at `value.start`) outside the relative
/// spans `kept`.
fn outside(value: Range<usize>, kept: &[Range<usize>]) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    let mut at = value.start;
    for k in kept {
        let (start, end) = (value.start + k.start, value.start + k.end);
        if start > at {
            out.push(at..start);
        }
        at = at.max(end);
    }
    if at < value.end {
        out.push(at..value.end);
    }
    out
}

/// The `digits.digits` a MIME version opens with.
fn version(value: &[u8]) -> Option<Range<usize>> {
    let start = value.iter().position(|b| !b.is_ascii_whitespace())?;
    let digits = |from: usize| value[from..].iter().take_while(|b| b.is_ascii_digit()).count();
    let major = digits(start);
    let dot = start + major;
    let minor = (major > 0 && value.get(dot) == Some(&b'.')).then(|| digits(dot + 1))?;
    (minor > 0).then_some(start..dot + 1 + minor)
}

/// Each plain language tag of a language list: a primary language of two or
/// three letters, then at most a script of four letters and a region of two
/// letters or three digits.
fn languages(value: &[u8]) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    let mut at = 0;
    for item in value.split(|b| *b == b',') {
        let lead = item.iter().take_while(|b| b.is_ascii_whitespace()).count();
        let tag = item[lead..].trim_ascii_end();
        if plain_tag(tag) {
            out.push(at + lead..at + lead + tag.len());
        }
        at += item.len() + 1;
    }
    out
}

/// Whether `tag` is a plain language tag ([`languages`]).
fn plain_tag(tag: &[u8]) -> bool {
    let letters = |s: &[u8], len: usize| s.len() == len && s.iter().all(u8::is_ascii_alphabetic);
    let region = |s: &[u8]| letters(s, 2) || (s.len() == 3 && s.iter().all(u8::is_ascii_digit));
    let subtags: Vec<&[u8]> = tag.split(|b| *b == b'-').collect();
    match subtags.as_slice() {
        [primary, rest @ ..] if letters(primary, 2) || letters(primary, 3) => match rest {
            [] => true,
            [one] => letters(one, 4) || region(one),
            [script, r] => letters(script, 4) && region(r),
            _ => false,
        },
        _ => false,
    }
}

/// The registered words of a disposition ([`DISPOSITION_TYPES`],
/// [`DISPOSITION_PARAMS`], [`HANDLINGS`]).
fn disposition(value: &[u8]) -> Vec<Range<usize>> {
    let read = params::spanned(value);
    let listed = |r: &Range<usize>, list: &[&str]| {
        list.iter().any(|w| value[r.clone()].eq_ignore_ascii_case(w.as_bytes()))
    };
    let mut out = Vec::new();
    if listed(&read.lead, DISPOSITION_TYPES) {
        out.push(read.lead.clone());
    }
    for p in &read.params {
        if !listed(&p.name, DISPOSITION_PARAMS) {
            continue;
        }
        out.push(p.name.clone());
        let handling = value[p.name.clone()].eq_ignore_ascii_case(b"handling");
        if let Some(v) = p.value.clone().filter(|v| handling && listed(v, HANDLINGS)) {
            out.push(v);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `value` of the field `name` as the rewrite leaves it, each redacted
    /// letter or digit shown as `#`, punctuation kept as the redaction keeps it.
    fn left(name: &str, value: &str, understood: bool) -> String {
        let mut out = value.as_bytes().to_vec();
        for span in redacted(name, 0..value.len(), value.as_bytes(), understood) {
            for b in &mut out[span] {
                if !b.is_ascii_punctuation() && *b != b' ' {
                    *b = b'#';
                }
            }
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
            ("Content-Language", "fr-CA, en, zh-Hant-TW, es-419"),
            ("Content-ID", "<order1@b.zz>"),
            ("Content-Disposition", "signal;handling=optional"),
            ("Content-Disposition", "session; handling=required"),
        ] {
            assert_eq!(left(name, value, false), value, "{name}");
        }
    }

    #[test]
    fn a_disposition_keeps_its_registered_words_alone() {
        assert_eq!(
            left(
                "Content-Disposition",
                "attachment; filename=\"Zorblat.vcf\";Quintavius;HANDLING=required;size=5550100",
                false
            ),
            "attachment; filename=\"#######.###\";##########;HANDLING=required;size=#######"
        );
        assert_eq!(
            left("Content-Disposition", "zorblat;handling=maybe", true),
            "#######;handling=#####"
        );
    }

    #[test]
    fn a_version_comment_and_a_private_language_are_redacted_in_every_head() {
        assert_eq!(
            left("MIME-Version", "1.0 (Zorblat Quintavius)", true),
            "1.0 (####### ##########)"
        );
        assert_eq!(left("Content-Language", "x-quintavius, fr", true), "#-##########, fr");
        assert_eq!(left("Content-Language", "en-zorblat", false), "##-#######");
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
        assert_eq!(left("c", "application/sdp", false), "###########/###");
    }

    #[test]
    fn the_framing_a_reader_decides_on_leaves_the_boundary_out() {
        let decided = |v: &str| decides("Content-Type", v.as_bytes());
        assert_eq!(decided("multipart/mixed;boundary=a1"), decided("multipart/mixed;boundary=b2"));
        assert_ne!(
            decided("application/isup;version=itu-t92+"),
            decided("application/isup;version=x")
        );
        assert_eq!(decides("Content-ID", b"<a@b>"), None);
    }
}
