//! The escapes of a part of a URI (RFC 3986 §2.1 and §2.4, RFC 3261 §25.1
//! `escaped`): the bytes a part's text stands for, a plain text spelled as
//! a part that stands for it, and a part's text written escaped where its
//! place does not admit a byte.

use crate::write_check::{Position, WriteRefusal};

use super::Uri;

impl Uri {
    /// The bytes `text`, a part of a URI as written, stands for: each `%`
    /// and two hexadecimal digits the byte it escapes, every other byte as
    /// written. `None` when a `%` begins no escape, whose bytes no reading
    /// of the part settles.
    pub fn unescaped(text: &str) -> Option<Vec<u8>> {
        let bytes = text.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut digits_left = 0usize;
        for (at, &byte) in bytes.iter().enumerate() {
            if digits_left > 0 {
                digits_left -= 1;
                continue;
            }
            match byte {
                b'%' => {
                    out.push(escape_at(bytes, at)?);
                    digits_left = 2;
                }
                _ => out.push(byte),
            }
        }
        Some(out)
    }

    /// `text`, a plain text, spelled as the text of a part of a URI that
    /// stands for it before the part's writer escapes the rest: each `%`
    /// written `%25` (RFC 3986 §2.4), every other byte as it is. The result
    /// holds no `%` that begins no escape, and its escapes are those `%25`
    /// alone, so no `%` of `text` becomes an escape or joins the text
    /// beside it into one.
    pub fn percent_escaped(text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        for written in text.chars() {
            match written {
                '%' => out.push_str("%25"),
                _ => out.push(written),
            }
        }
        out
    }
}

/// The byte of the escape at `at` of `bytes`; `None` when no `%` and two
/// hexadecimal digits stand there.
pub(super) fn escape_at(bytes: &[u8], at: usize) -> Option<u8> {
    match bytes.get(at..) {
        Some([b'%', high, low, ..]) => {
            let digit = |byte: &u8| char::from(*byte).to_digit(16);
            let value = digit(high)?.checked_mul(16)?.checked_add(digit(low)?)?;
            u8::try_from(value).ok()
        }
        _ => None,
    }
}

/// `text` with each byte outside `raw` written as an escape, an escape it
/// already holds kept; refused at `position` when empty, holding CR, LF or
/// NUL, or a `%` that starts no escape.
pub(super) fn escaped(
    text: &str,
    raw: fn(u8) -> bool,
    position: Position,
) -> Result<String, WriteRefusal> {
    let refusal = |reason: String| WriteRefusal { position, reason };
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return Err(refusal("empty".to_owned()));
    }
    let mut out = String::with_capacity(text.len());
    let mut escape_left = 0usize;
    for (at, &byte) in bytes.iter().enumerate() {
        if escape_left > 0 {
            out.push(char::from(byte));
            escape_left -= 1;
            continue;
        }
        match byte {
            b'%' if escape_at(bytes, at).is_some() => {
                out.push('%');
                escape_left = 2;
            }
            b'%' => return Err(refusal(format!("a `%` that starts no escape at {at}"))),
            b'\r' | b'\n' | 0 => return Err(refusal(format!("byte 0x{byte:02x} at {at}"))),
            _ if raw(byte) => out.push(char::from(byte)),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_escape_stands_for_its_byte_and_every_other_byte_for_itself() {
        for (text, bytes) in [
            ("", &b""[..]),
            ("5550100", b"5550100"),
            ("%2B555", b"+555"),
            ("%2b555", b"+555"),
            ("a%25b", b"a%b"),
            ("%00%0D%0A", b"\0\r\n"),
            ("%C3%A9", &[0xc3, 0xa9]),
            ("%C3", &[0xc3]),
            ("é", "é".as_bytes()),
        ] {
            assert_eq!(Uri::unescaped(text).as_deref(), Some(bytes), "{text}");
        }
    }

    #[test]
    fn a_percent_that_begins_no_escape_stands_for_nothing() {
        for text in ["%", "100%", "%4", "%4%31", "%zz", "a%g1", "%%41"] {
            assert_eq!(Uri::unescaped(text), None, "{text}");
        }
    }

    #[test]
    fn a_plain_percent_is_spelled_as_its_escape() {
        for (text, spelled) in [
            ("", ""),
            ("5550100", "5550100"),
            ("%", "%25"),
            ("%4", "%254"),
            ("%39", "%2539"),
            ("a;b%2C", "a;b%252C"),
            ("é%", "é%25"),
        ] {
            assert_eq!(Uri::percent_escaped(text), spelled, "{text}");
            assert_eq!(
                Uri::unescaped(&Uri::percent_escaped(text)).as_deref(),
                Some(text.as_bytes())
            );
        }
    }
}
