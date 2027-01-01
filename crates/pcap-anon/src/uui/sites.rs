//! Where the User-to-User payloads of a datagram stand, in the header and in
//! the escaped `?User-to-User=` URI header, and the redaction of each one the
//! tool does not read, in place: the width, the punctuation and the
//! parameters stay, and the same characters elsewhere are untouched.
//!
//! A payload is read when it decodes, under its encoding, to text
//! ([`super::UuiEncoding`], [`super::is_text`]), and its digits and letters
//! are written as such: the rewrite finds no number in one that spells them
//! as percent escapes.

use std::collections::HashSet;
use std::ops::Range;

use super::{decode, elements, is_text, Uui, UuiEncoding};

const NAME: &[u8] = b"user-to-user";

/// One byte of a value once its percent escapes are decoded, and the bytes
/// of the datagram that spell it.
#[derive(Clone)]
struct Spelt {
    byte: u8,
    at: Range<usize>,
}

impl Spelt {
    fn escaped(&self) -> bool {
        self.at.len() > 1
    }
}

/// A payload the tool does not read, decoded, and its bytes once redacted.
struct Unread {
    payload: Vec<Spelt>,
    redacted: Vec<u8>,
}

impl Unread {
    fn is_redacted(&self) -> bool {
        self.payload.iter().zip(&self.redacted).all(|(spelt, to)| spelt.byte == *to)
    }
}

/// The bytes of the datagram `spelt` stands on.
fn span_of(spelt: &[Spelt]) -> Range<usize> {
    let first = spelt.first().map_or(0, |s| s.at.start);
    first..spelt.last().map_or(first, |s| s.at.end)
}

/// `raw` with every payload the tool does not read redacted, its width kept.
pub(crate) fn redact(raw: &[u8]) -> Vec<u8> {
    let mut out = raw.to_vec();
    for site in values(raw).into_iter().flat_map(|value| unread_in(&value)) {
        write_redacted(&site, &mut out);
    }
    out
}

/// The span of every payload of `raw`, read or not: its digits are its own
/// pass's, those of a parameter beside it a header value's like any other.
pub(crate) fn payload_spans(raw: &[u8]) -> Vec<Range<usize>> {
    let payloads = |value: Vec<Spelt>| {
        let text: Vec<u8> = value.iter().map(|s| s.byte).collect();
        let spans = elements(&text).into_iter().map(|e| span_of(&value[e.payload]));
        spans.collect::<Vec<_>>()
    };
    values(raw).into_iter().flat_map(payloads).collect()
}

/// A correlation token, redacted as [`redact`] does in a datagram where it is
/// a User-to-User value: where it holds one of the document's `unread`
/// payloads whole.
pub(crate) fn redact_token(value: &str, unread: &HashSet<Vec<u8>>) -> String {
    if !Uui::all_of(value).iter().any(|u| unread.contains(u.payload.as_bytes())) {
        return value.to_string();
    }
    let mut out = value.as_bytes().to_vec();
    for site in unread_in(&plain(value.as_bytes(), 0..value.len())) {
        write_redacted(&site, &mut out);
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Every payload of `raw` the tool does not read and that is not redacted,
/// decoded.
pub(crate) fn unread(raw: &[u8]) -> Vec<Vec<u8>> {
    let sites = values(raw).into_iter().flat_map(|value| unread_in(&value));
    sites
        .filter(|site| !site.is_redacted())
        .map(|site| site.payload.iter().map(|s| s.byte).collect())
        .collect()
}

/// How many payloads of `out` the tool does not read stand as the raw
/// datagram `raw` holds them, one a redaction would not change left out. In a
/// datagram whose width changed, each does.
pub(crate) fn left_unread(out: &[u8], raw: Option<&[u8]>) -> usize {
    let raw = raw.filter(|raw| raw.len() == out.len());
    let in_place = |span: Range<usize>| raw.is_none_or(|raw| raw[span.clone()] == out[span]);
    let sites = values(out).into_iter().flat_map(|value| unread_in(&value));
    sites.filter(|site| !site.is_redacted() && in_place(span_of(&site.payload))).count()
}

fn write_redacted(site: &Unread, out: &mut [u8]) {
    for (spelt, to) in site.payload.iter().zip(&site.redacted) {
        if spelt.byte == *to {
            continue;
        }
        if spelt.escaped() {
            out[spelt.at.clone()].copy_from_slice(format!("%{to:02X}").as_bytes());
        } else {
            out[spelt.at.start] = *to;
        }
    }
}

/// The payloads of one value the tool does not read.
fn unread_in(value: &[Spelt]) -> Vec<Unread> {
    let text: Vec<u8> = value.iter().map(|s| s.byte).collect();
    elements(&text)
        .into_iter()
        .filter_map(|element| {
            let payload = value[element.payload.clone()].to_vec();
            let text = &text[element.payload];
            let read = Uui::of(&String::from_utf8_lossy(text), element.encoding.as_deref());
            (!is_read(&read, &payload)).then(|| Unread { payload, redacted: redacted(text) })
        })
        .collect()
}

fn is_read(uui: &Uui, payload: &[Spelt]) -> bool {
    let escaped = |allowed: fn(u8) -> bool| payload.iter().any(|s| s.escaped() && !allowed(s.byte));
    match uui.encoding {
        UuiEncoding::Hex => {
            decode(&uui.payload).is_some_and(|b| is_text(&b)) && !escaped(|_| false)
        }
        UuiEncoding::Text => !escaped(|b| !b.is_ascii_alphanumeric()),
        UuiEncoding::Base64 => !escaped(|b| b == b'='),
        UuiEncoding::Unread => false,
    }
}

/// `payload` redacted: hex digits alone become zeros; in any other payload a
/// digit becomes `0`, a letter and a byte of a non-ASCII character `x`.
fn redacted(payload: &[u8]) -> Vec<u8> {
    let hex = payload.iter().all(u8::is_ascii_hexdigit);
    let masked = |b: &u8| match b {
        _ if hex || b.is_ascii_digit() => b'0',
        b'a'..=b'z' | b'A'..=b'Z' | 0x80.. => b'x',
        _ => *b,
    };
    payload.iter().map(masked).collect()
}

/// Every User-to-User value of `raw`: each header line of that name, its
/// folded lines included, whichever part of the datagram it stands in, and
/// each escaped URI header, decoded.
fn values(raw: &[u8]) -> Vec<Vec<Spelt>> {
    let mut out = Vec::new();
    let mut at = 0;
    while at + NAME.len() < raw.len() {
        let end = at + NAME.len();
        if !raw[at..end].eq_ignore_ascii_case(NAME) {
            at += 1;
            continue;
        }
        match at.checked_sub(1).map(|before| raw[before]) {
            None | Some(b'\n') => {
                let blanks = raw[end..].iter().take_while(|b| matches!(b, b' ' | b'\t')).count();
                if raw.get(end + blanks) == Some(&b':') {
                    let start = end + blanks + 1;
                    out.push(plain(raw, start..header_end(raw, start)));
                }
            }
            Some(b'?' | b'&') if raw[end] == b'=' => out.push(unescaped(raw, end + 1)),
            _ => {}
        }
        at = end;
    }
    out
}

/// Where the header value that starts at `from` ends: the first line break
/// no folded line follows (RFC 3261 §7.3.1).
fn header_end(raw: &[u8], from: usize) -> usize {
    let breaks = (from..raw.len()).filter(|&i| raw[i] == b'\n');
    let mut ends = breaks.filter(|&i| !matches!(raw.get(i + 1), Some(b' ' | b'\t')));
    ends.next().unwrap_or(raw.len())
}

fn plain(raw: &[u8], within: Range<usize>) -> Vec<Spelt> {
    within.map(|i| Spelt { byte: raw[i], at: i..i + 1 }).collect()
}

/// The URI header value that starts at `from`, decoded: up to the first byte
/// that none holds unescaped (RFC 3261 §25.1, `hvalue`).
fn unescaped(raw: &[u8], from: usize) -> Vec<Spelt> {
    let mut out = Vec::new();
    let mut i = from;
    while i < raw.len() && !raw[i].is_ascii_whitespace() && !b"&<>\",;".contains(&raw[i]) {
        let escape = raw.get(i + 1..i + 3).filter(|_| raw[i] == b'%');
        let byte = escape
            .filter(|hex| hex.iter().all(u8::is_ascii_hexdigit))
            .and_then(|hex| u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok());
        let width = if byte.is_some() { 3 } else { 1 };
        out.push(Spelt { byte: byte.unwrap_or(raw[i]), at: i..i + width });
        i += width;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn redacted_text(raw: &str) -> String {
        String::from_utf8(redact(raw.as_bytes())).expect("text")
    }

    #[test]
    fn a_payload_is_found_in_every_form_it_is_written_in() {
        for (raw, redacted) in [
            ("user-to-user : zed9\r\nX: zed9\r\n", "user-to-user : xxx0\r\nX: zed9\r\n"),
            ("User-to-User: a;x=\r\n zed9, zed9\r\n", "User-to-User: 0;x=\r\n zed9, xxx0\r\n"),
            ("User-to-User:\r\n zed9\r\nX: zed9", "User-to-User:\r\n xxx0\r\nX: zed9"),
            ("X-User-to-User: zed9\r\n", "X-User-to-User: zed9\r\n"),
            ("<sip:a@b?Subject=z&User-to-User=zed9>", "<sip:a@b?Subject=z&User-to-User=xxx0>"),
            ("sip:a@b?User-to-User=zed9;tag=zed9", "sip:a@b?User-to-User=xxx0;tag=zed9"),
            ("sip:a@b?User-to-User=%C3%A9%2", "sip:a@b?User-to-User=%78%78%0"),
        ] {
            assert_eq!(redacted_text(raw), redacted, "{raw}");
        }
        for short in ["User-to-User", "User-to-User:", "?User-to-User=", "User-to-User: \r\n"] {
            assert_eq!(redacted_text(short), short);
        }
    }

    #[test]
    fn the_spans_are_the_payloads_alone() {
        let raw = "User-to-User: 04ab;ref=15553334444, \"zed9\"\r\n?User-to-User=%30a%3Bref%3D5";
        let spans = payload_spans(raw.as_bytes());
        let texts: Vec<&str> = spans.into_iter().map(|span| &raw[span]).collect();
        assert_eq!(texts, ["04ab", "zed9", "%30a"]);
    }

    #[test]
    fn a_payload_that_reads_is_untouched() {
        for raw in [
            "User-to-User: 0435353532;encoding=hex\r\n",
            "User-to-User: zed9;encoding=text\r\n",
            "User-to-User: NTU1MjAxMDEyMyBkZXNrYm94;encoding=base64\r\n",
            "sip:a@b?User-to-User=NTU1MjAxMDEyMyBkZXNrYg%3D%3D%3Bencoding%3Dbase64",
        ] {
            assert_eq!(redacted_text(raw), raw);
            assert_eq!(left_unread(raw.as_bytes(), None), 0, "{raw}");
        }
    }

    #[test]
    fn a_payload_left_is_counted_until_it_is_redacted() {
        let raw = b"User-to-User: zed9, zed8, ab\r\n";
        assert_eq!(left_unread(raw, Some(raw)), 3);
        assert_eq!(left_unread(b"User-to-User: zed9, xxx0, 00\r\n", Some(raw)), 1);
        assert_eq!(left_unread(&redact(raw), Some(raw)), 0);
        assert_eq!(unread(raw), [b"zed9".to_vec(), b"zed8".to_vec(), b"ab".to_vec()]);
    }
}
