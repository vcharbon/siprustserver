//! Percent-encoding normalization of the user part of a sip or sips URI,
//! after RFC 3986 §6.2.2.2 over the bytes RFC 3261 §25.1 lets the place
//! hold unescaped: an escape of such a byte is that byte, every other
//! escape takes capital hexadecimal digits, and a `%` that starts no escape
//! and every other byte stay as written. Two users holding no `%` that
//! starts no escape, that differ only in which of those bytes are escaped
//! and in the letter case of their escapes, normalize to one text.

use super::user_part::{is_user_alone_char, is_user_param_char};
use super::Uri;

impl Uri {
    /// `user`, a user alone as [`user_alone`](Self::user_alone) reads it,
    /// normalized: each escape of a byte that
    /// [`with_user_alone`](Self::with_user_alone) writes unescaped is that
    /// byte, each other escape is in capitals, every other byte as written.
    /// An escape of a hexadecimal digit after a `%` that starts no escape,
    /// or after such a `%` and one digit, stays an escape, so normalizing
    /// never forms an escape. Total and idempotent; the normalized user of a
    /// URI the writer wrote is written back unchanged.
    pub fn normalized_user_alone(user: &str) -> String {
        normalized(user, is_user_alone_char)
    }

    /// `value`, the value of a user parameter as
    /// [`user_params`](Self::user_params) reads it, normalized as
    /// [`normalized_user_alone`](Self::normalized_user_alone) normalizes a
    /// user, over the bytes [`with_user_param`](Self::with_user_param)
    /// writes unescaped.
    pub fn normalized_user_param(value: &str) -> String {
        normalized(value, is_user_param_char)
    }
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

/// `text` with each escape of a byte `raw` admits written as that byte and
/// every other escape in capitals.
fn normalized(text: &str, raw: fn(u8) -> bool) -> String {
    let mut out = String::with_capacity(text.len());
    let mut stray = Stray::Closed;
    let mut digits_left = 0usize;
    for (at, written) in text.char_indices() {
        if digits_left > 0 {
            digits_left -= 1;
            continue;
        }
        let Some(byte) = escape(text.get(at..).unwrap_or_default()) else {
            out.push(written);
            stray = stray.after(written);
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

/// The byte the escape at the start of `text` stands for.
fn escape(text: &str) -> Option<u8> {
    match text.as_bytes() {
        [b'%', high, low, ..] => {
            let digit = |byte: &u8| char::from(*byte).to_digit(16);
            let value = digit(high)?.checked_mul(16)?.checked_add(digit(low)?)?;
            u8::try_from(value).ok()
        }
        _ => None,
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
        ] {
            assert_eq!(user(written), normal, "{written}");
        }
    }

    #[test]
    fn a_user_parameter_keeps_the_bytes_a_user_alone_admits_escaped() {
        assert_eq!(Uri::normalized_user_param("%61%3d%2c%2b"), "a%3D%2C+");
        assert_eq!(Uri::normalized_user_alone("%61%3d%2c%2b"), "a=,+");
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

    proptest! {
        #![proptest_config(ProptestConfig { cases: 2048, failure_persistence: None, ..ProptestConfig::default() })]

        #[test]
        fn normalizing_twice_is_normalizing_once(text in "[%0-9A-Fa-f;x+]{0,12}|\\PC{0,16}") {
            let once = user(&text);
            prop_assert_eq!(user(&once), once.clone());
            let param = Uri::normalized_user_param(&text);
            prop_assert_eq!(Uri::normalized_user_param(&param), param);
        }

        #[test]
        fn normalizing_forms_no_escape(text in "[%0-9A-Fa-f;x+]{0,12}") {
            let escapes = |text: &str| text.as_bytes().windows(3).filter(|w| {
                w.first() == Some(&b'%') && w.iter().skip(1).all(u8::is_ascii_hexdigit)
            }).count();
            prop_assert!(escapes(&user(&text)) <= escapes(&text));
        }

        #[test]
        fn the_normalized_user_the_writer_wrote_is_written_back_unchanged(
            text in "[%0-9A-Fa-f;x+@:\"é=,]{1,12}|\\PC{1,16}",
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
