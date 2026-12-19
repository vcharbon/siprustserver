//! Percent-encoding normalization of the user part and the parameters of a
//! sip or sips URI, after RFC 3986 §6.2.2.2 over the bytes RFC 3261 §25.1
//! lets each place hold unescaped: an escape of such a byte is that byte,
//! every other escape takes capital hexadecimal digits, and a `%` that
//! starts no escape stays as written. In the user part, a byte the place's
//! writer writes as an escape is that escape too; in a URI parameter every
//! other byte stays as written. Two texts holding no `%` that starts no
//! escape, that differ only in which of those bytes are escaped and in the
//! letter case of their escapes, normalize to one text.

use crate::char_class::is_unreserved;

use super::escape::escape_at;
use super::user_part::{is_user_alone_char, is_user_param_char};
use super::Uri;

impl Uri {
    /// `user`, a user alone as [`user_alone`](Self::user_alone) reads it,
    /// normalized: each escape of a byte that
    /// [`with_user_alone`](Self::with_user_alone) writes unescaped is that
    /// byte, each other escape is in capitals, each other byte that writer
    /// escapes (a `?`, a byte that is not ASCII) is its escape, a `%` that
    /// starts no escape as written. An escape of a hexadecimal digit after
    /// a `%` that starts no escape, or after such a `%` and one digit, stays
    /// an escape, so normalizing never forms an escape. Total and
    /// idempotent; it keeps the bytes the user stands for, and a normalized
    /// user holding no `%` that starts no escape is written back unchanged
    /// by the writer.
    pub fn normalized_user_alone(user: &str) -> String {
        normalized(user, is_user_alone_char, Unadmitted::Escaped)
    }

    /// `value`, the value of a user parameter as
    /// [`user_params`](Self::user_params) reads it, normalized as
    /// [`normalized_user_alone`](Self::normalized_user_alone) normalizes a
    /// user, over the bytes [`with_user_param`](Self::with_user_param)
    /// writes unescaped: a `=`, a `,` and a `?` the reader takes in a value
    /// are their escapes.
    pub fn normalized_user_param(value: &str) -> String {
        normalized(value, is_user_param_char, Unadmitted::Escaped)
    }

    /// `text`, the name or the value of a URI parameter as
    /// [`params`](Self::params) reads it, normalized (RFC 3261 §19.1.4, RFC
    /// 3986 §6.2.2.2): each escape of an `unreserved` byte, or of a `[` or a
    /// `]`, the `param-unreserved` bytes outside `reserved`, is that byte,
    /// each other escape is in capitals, every other byte as written, an
    /// escape of a hexadecimal digit after a `%` that starts no escape kept
    /// as [`normalized_user_alone`](Self::normalized_user_alone) keeps it.
    /// Letter case is the caller's: a name compares without it.
    pub fn normalized_uri_param(text: &str) -> String {
        normalized(text, is_unreserved_in_param, Unadmitted::AsWritten)
    }

    /// `value`, the value of a URI parameter as [`params`](Self::params)
    /// reads it, normalized as
    /// [`normalized_uri_param`](Self::normalized_uri_param) normalizes it,
    /// every letter outside an escape in lower case: RFC 3261 §19.1.4
    /// compares a parameter's value without letter case.
    pub fn normalized_uri_param_value(value: &str) -> String {
        lowered_outside_escapes(&Self::normalized_uri_param(value))
    }

    /// `name`, the name of a URI parameter as [`params`](Self::params)
    /// reads it, in the one spelling RFC 3261 §19.1.4 compares names in:
    /// normalized as [`normalized_uri_param`](Self::normalized_uri_param)
    /// normalizes it, each letter outside an escape in lower case. Over the
    /// text `paramchar` admits, an escape of a byte outside `reserved` is
    /// that byte (`x%5Ba` is `x[a`, `%74ag` is `tag`), and an escape of a
    /// `reserved` byte makes another name than the byte written plain (`x/a`
    /// and `x%2Fa` are two names).
    pub fn uri_param_name(name: &str) -> String {
        lowered_outside_escapes(&Self::normalized_uri_param(name))
    }

    /// Whether the URI parameter written `held` is the one named `name`:
    /// their [`uri_param_name`](Self::uri_param_name)s are equal. The one
    /// answer the stack gives: the reader's rule that a name appears once
    /// (§19.1.1), [`equivalent`](Self::equivalent), [`param`](Self::param),
    /// [`with_param`](Self::with_param) and
    /// [`without_param`](Self::without_param) ask it.
    pub fn same_uri_param(held: &str, name: &str) -> bool {
        if held.eq_ignore_ascii_case(name) {
            return true;
        }
        (held.contains('%') || name.contains('%'))
            && Self::uri_param_name(held) == Self::uri_param_name(name)
    }

    /// Whether the user parameter written `held` is the one named `name`,
    /// of a sip or sips URI's user part (RFC 4904) or of a `tel` URI (RFC
    /// 3966 §3): the two names normalized as
    /// [`normalized_user_param`](Self::normalized_user_param) normalizes a
    /// value, letter case ignored, so two names that stand for the same
    /// bytes, each escape read as its byte, are one parameter. RFC 3261
    /// §19.1.4 reads an escape of a byte outside `reserved` as that byte;
    /// in the user part every `reserved` byte, which a user holds plain or
    /// its writer escapes, reads the same either way. The one answer the
    /// stack gives: [`with_user_param`](Self::with_user_param) and
    /// [`without_user_param`](Self::without_user_param) ask it.
    pub fn same_user_param(held: &str, name: &str) -> bool {
        Self::normalized_user_param(held).eq_ignore_ascii_case(&Self::normalized_user_param(name))
    }
}

/// `normalized`, a normalized text, each letter outside an escape in lower
/// case and the digits of each escape as written.
fn lowered_outside_escapes(normalized: &str) -> String {
    let mut out = String::with_capacity(normalized.len());
    let mut digits_left = 0usize;
    for (at, written) in normalized.char_indices() {
        if digits_left > 0 {
            digits_left -= 1;
            out.push(written);
        } else if escape_at(normalized.as_bytes(), at).is_some() {
            digits_left = 2;
            out.push(written);
        } else {
            out.push(written.to_ascii_lowercase());
        }
    }
    out
}

/// Whether a URI parameter holds `byte` unescaped and RFC 3261 §19.1.4
/// reads its escape as the byte: `unreserved`, `[` and `]`.
fn is_unreserved_in_param(byte: u8) -> bool {
    is_unreserved(byte) || matches!(byte, b'[' | b']')
}

/// What normalizing does with a byte written unescaped that its place's
/// writer would escape.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Unadmitted {
    /// Writes it as its escape.
    Escaped,
    /// Keeps it as written.
    AsWritten,
}

/// The hexadecimal digits written after the last `%` that starts no
/// escape, while fewer than two follow it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stray {
    Closed,
    Open,
    OneDigit,
}

impl Stray {
    fn after(self, written: char) -> Self {
        match (self, written) {
            (_, '%') => Self::Open,
            (Self::Open, digit) if digit.is_ascii_hexdigit() => Self::OneDigit,
            _ => Self::Closed,
        }
    }
}

/// `text` with each escape of a byte `raw` admits written as that byte,
/// every other escape in capitals, and each other byte `raw` does not admit
/// but a `%` written as `unadmitted` says.
fn normalized(text: &str, raw: fn(u8) -> bool, unadmitted: Unadmitted) -> String {
    let mut out = String::with_capacity(text.len());
    let mut stray = Stray::Closed;
    let mut digits_left = 0usize;
    for (at, written) in text.char_indices() {
        if digits_left > 0 {
            digits_left -= 1;
            continue;
        }
        let Some(byte) = escape_at(text.as_bytes(), at) else {
            let admitted = u8::try_from(written).is_ok_and(raw);
            if written == '%' || admitted || unadmitted == Unadmitted::AsWritten {
                out.push(written);
                stray = stray.after(written);
            } else {
                push_escapes(&mut out, written);
                stray = Stray::Closed;
            }
            continue;
        };
        let decoded = char::from(byte);
        let forms_an_escape = stray != Stray::Closed && decoded.is_ascii_hexdigit();
        if raw(byte) && !forms_an_escape {
            out.push(decoded);
            stray = stray.after(decoded);
        } else {
            out.push_str(&format!("%{byte:02X}"));
            stray = Stray::Closed;
        }
        digits_left = 2;
    }
    out
}

/// Each byte of `written` as an escape in capitals.
fn push_escapes(out: &mut String, written: char) {
    let mut bytes = [0u8; 4];
    for byte in written.encode_utf8(&mut bytes).bytes() {
        out.push_str(&format!("%{byte:02X}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sip_str::SipStr;
    use proptest::prelude::*;

    fn user(text: &str) -> String {
        Uri::normalized_user_alone(text)
    }

    #[test]
    fn an_escape_of_an_admitted_byte_reads_as_that_byte() {
        for (written, normal) in [
            ("%35%35%35", "555"),
            ("%2b1555", "+1555"),
            ("%2B1555", "+1555"),
            ("%61lice", "alice"),
            ("%3b", "%3B"),
            ("a%3fb", "a%3Fb"),
            ("%40", "%40"),
            ("%25", "%25"),
            ("%c3%a9", "%C3%A9"),
            ("5550100", "5550100"),
            ("", ""),
        ] {
            assert_eq!(user(written), normal, "{written}");
        }
    }

    #[test]
    fn a_byte_the_writer_escapes_reads_as_its_escape() {
        for (written, normal) in [("a?b", "a%3Fb"), ("é", "%C3%A9"), ("1?%3f", "1%3F%3F")] {
            assert_eq!(user(written), normal, "{written}");
        }
        assert_eq!(Uri::normalized_user_param("a=b,c?d"), "a%3Db%2Cc%3Fd");
        assert_eq!(Uri::normalized_user_param("a%3db%2cc%3fd"), "a%3Db%2Cc%3Fd");
    }

    #[test]
    fn a_percent_that_starts_no_escape_stays_and_forms_none() {
        for (written, normal) in [
            ("100%", "100%"),
            ("%zz", "%zz"),
            ("%4%31", "%4%31"),
            ("%%34%31", "%%341"),
            ("%%341", "%%341"),
            ("%%2b", "%+"),
            ("%4%2b", "%4+"),
            ("%%3b", "%%3B"),
            ("%4x%31", "%4x1"),
            ("%4?", "%4%3F"),
        ] {
            assert_eq!(user(written), normal, "{written}");
        }
    }

    #[test]
    fn a_user_parameter_keeps_the_bytes_a_user_alone_admits_escaped() {
        assert_eq!(Uri::normalized_user_param("%61%3d%2c%2b"), "a%3D%2C+");
        assert_eq!(Uri::normalized_user_alone("%61%3d%2c%2b"), "a=,+");
    }

    /// A value compares without letter case: its letters read in lower case,
    /// the digits of an escape left as normalizing writes them.
    #[test]
    fn a_uri_parameter_value_reads_in_lower_case_but_for_its_escapes() {
        for (written, normal) in [
            ("PHONE", "phone"),
            ("%70hONE", "phone"),
            ("A%3bB", "a%3Bb"),
            ("%4A", "j"),
            ("%4%31Z", "%4%31z"),
            ("É", "É"),
        ] {
            assert_eq!(Uri::normalized_uri_param_value(written), normal, "{written}");
        }
    }

    #[test]
    fn a_uri_parameter_reads_an_unreserved_escape_as_its_byte_and_keeps_the_rest() {
        for (written, normal) in [
            ("%70hone", "phone"),
            ("%75ser", "user"),
            ("PHONE", "PHONE"),
            ("a%3bb", "a%3Bb"),
            ("%2b1555", "%2B1555"),
            ("a:b", "a:b"),
            ("%5b1%5D", "[1]"),
            ("a?b", "a?b"),
            ("%4%31", "%4%31"),
        ] {
            assert_eq!(Uri::normalized_uri_param(written), normal, "{written}");
        }
    }

    fn written_user(text: &str) -> Option<String> {
        let uri = Uri::sip("192.0.2.10").with_user_alone(text).ok()?;
        let reread = Uri::parse(&SipStr::owned(&uri.to_string())).ok()?;
        reread.user_alone().map(str::to_owned)
    }

    fn written_param(text: &str) -> Option<String> {
        let uri = Uri::sip_user("5550100", "192.0.2.10").with_user_param("tgrp", text).ok()?;
        let reread = Uri::parse(&SipStr::owned(&uri.to_string())).ok()?;
        let value = reread.user_params().find(|(name, _)| *name == "tgrp")?.1;
        value.map(str::to_owned)
    }

    /// The bytes `text` stands for, each `%` and two hexadecimal digits
    /// read as the byte it escapes and a `%` that starts no escape as
    /// itself, decoded here and not by the code under test.
    fn stands_for(text: &str) -> Vec<u8> {
        let bytes = text.as_bytes();
        let hex = |at: usize| bytes.get(at).and_then(|b| char::from(*b).to_digit(16));
        let mut out = Vec::new();
        let mut at = 0;
        while let Some(&byte) = bytes.get(at) {
            match (byte, hex(at + 1), hex(at + 2)) {
                (b'%', Some(high), Some(low)) => {
                    out.extend(u8::try_from(high * 16 + low));
                    at += 3;
                }
                _ => {
                    out.push(byte);
                    at += 1;
                }
            }
        }
        out
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 2048, failure_persistence: None, ..ProptestConfig::default() })]

        #[test]
        fn normalizing_twice_is_normalizing_once(text in "[%0-9A-Fa-f;x+?=,é]{0,12}|\\PC{0,16}") {
            let once = user(&text);
            prop_assert_eq!(user(&once), once.clone());
            let param = Uri::normalized_user_param(&text);
            prop_assert_eq!(Uri::normalized_user_param(&param), param);
            let uri_param = Uri::normalized_uri_param(&text);
            prop_assert_eq!(Uri::normalized_uri_param(&uri_param), uri_param);
        }

        /// Normalizing keeps the bytes a text stands for, a `%` that starts
        /// no escape read as itself: an escape formed, even while another
        /// is decoded, reads another byte and fails it.
        #[test]
        fn normalizing_keeps_the_bytes_a_text_stands_for(text in "[%0-9A-Fa-f;x+?=,é]{0,12}") {
            prop_assert_eq!(stands_for(&user(&text)), stands_for(&text));
            prop_assert_eq!(stands_for(&Uri::normalized_user_param(&text)), stands_for(&text));
            prop_assert_eq!(stands_for(&Uri::normalized_uri_param(&text)), stands_for(&text));
        }

        #[test]
        fn the_normalized_user_the_writer_wrote_is_written_back_unchanged(
            text in "[%0-9A-Fa-f;x+@:\"é=,?]{1,12}|\\PC{1,16}",
        ) {
            if let Some(read) = written_user(&text) {
                let normal = user(&read);
                prop_assert_eq!(written_user(&normal), Some(normal.clone()));
            }
            if let Some(read) = written_param(&text) {
                let normal = Uri::normalized_user_param(&read);
                prop_assert_eq!(written_param(&normal), Some(normal.clone()));
            }
        }
    }
}
