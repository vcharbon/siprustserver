//! Where the User-to-User values of a datagram stand, and what the rewrite
//! reaches of each: its payloads and what stands beside them
//! ([`super::elements`]). The harvest and the rewrite read this one scan,
//! whether the datagram parses or not. A payload is rewritten where it
//! stands, to what it may keep ([`Uui::mapped`]) or redacted whole, and what
//! stands beside one is redacted whole; its width stays, and the same
//! characters elsewhere are untouched.
//!
//! A value stands behind the name `User-to-User`, any prefix (`X-`) ahead of
//! it, and its `:` or `=`, each byte written as such or as a percent escape
//! of any depth:
//! - a header field's runs to the end of its last folded line;
//! - a URI parameter's (`;User-to-User=`) ends at the next `;` or `?` too;
//! - any other, a URI header's among them (`?`, `&` or `&amp;` ahead of it),
//!   ends at a `&`, a `<` or a `>`, at the quote of a string it stands in, at
//!   a request line's ` SIP/2.0`, or at the end of its line.
//!
//! What ends a value written inside a URI that is itself escaped may be
//! escaped as deep. Nothing but that quote and the line's end ends a value
//! inside a string quoted in it.

use std::collections::HashSet;
use std::ops::Range;

use super::{elements, Element, Uui, UuiEncoding};

const NAME: &[u8] = b"user-to-user";

/// One byte of a value once its percent escapes are decoded, and the bytes
/// of the datagram that spell it.
#[derive(Clone)]
struct Spelt {
    byte: u8,
    at: Range<usize>,
}

impl Spelt {
    /// The byte the datagram spells at `at`, its percent escape decoded, one
    /// escaped again (`%253B`) included.
    fn read(raw: &[u8], at: usize) -> Option<Spelt> {
        let byte = *raw.get(at)?;
        let hex = |i: usize| {
            let two = raw.get(i..i + 2).filter(|two| two.iter().all(u8::is_ascii_hexdigit))?;
            u8::from_str_radix(std::str::from_utf8(two).ok()?, 16).ok()
        };
        let mut i = at + 1;
        while byte == b'%' && hex(i) == Some(b'%') && hex(i + 2).is_some() {
            i += 2;
        }
        Some(match hex(i).filter(|_| byte == b'%') {
            Some(byte) => Spelt { byte, at: at..i + 2 },
            None => Spelt { byte, at: at..at + 1 },
        })
    }

    /// How many times over the byte is escaped.
    fn depth(&self) -> usize {
        self.at.len() / 2
    }
}

/// One payload, or what stands beside one, where it stands.
pub(crate) struct Site {
    /// The payload, its escapes decoded; one that writes a letter or a digit
    /// as an escape is [`UuiEncoding::Unread`]. `None` beside a payload.
    pub(crate) uui: Option<Uui>,
    bytes: Vec<u8>,
    spelt: Vec<Spelt>,
}

impl Site {
    /// The bytes of the datagram the site stands on.
    pub(crate) fn span(&self) -> Range<usize> {
        let first = self.spelt.first().map_or(0, |s| s.at.start);
        first..self.spelt.last().map_or(first, |s| s.at.end)
    }

    /// Writes `to`, as wide as the site, over it in `out`, each escaped byte
    /// as an escape.
    fn write(&self, to: &[u8], out: &mut [u8]) {
        for (spelt, to) in self.spelt.iter().zip(to).filter(|(spelt, to)| spelt.byte != **to) {
            if spelt.depth() > 0 {
                let hex = spelt.at.end - 2..spelt.at.end;
                out[hex].copy_from_slice(format!("{to:02X}").as_bytes());
            } else {
                out[spelt.at.start] = *to;
            }
        }
    }
}

/// Every site of `raw`, in order, none overlapping.
pub(crate) fn sites(raw: &[u8]) -> Vec<Site> {
    let of_value = |value: Vec<Spelt>| {
        let text: Vec<u8> = value.iter().map(|s| s.byte).collect();
        let site = |element: Element| {
            let (bytes, spelt) = (text[element.at.clone()].to_vec(), value[element.at].to_vec());
            let uui = (!element.beside).then(|| {
                let read = Uui::of(&String::from_utf8_lossy(&bytes), element.encoding.as_deref());
                match spelt.iter().any(|s| s.depth() > 0 && s.byte.is_ascii_alphanumeric()) {
                    true => Uui { encoding: UuiEncoding::Unread, ..read },
                    false => read,
                }
            });
            Site { uui, bytes, spelt }
        };
        elements(&text).into_iter().map(site).collect::<Vec<_>>()
    };
    values(raw).into_iter().flat_map(of_value).collect()
}

/// The span of every site of `raw`.
pub(crate) fn spans(raw: &[u8]) -> Vec<Range<usize>> {
    sites(raw).iter().map(Site::span).collect()
}

/// `raw` rewritten by `pass`, a width-keeping rewrite, outside its sites, and
/// each payload to what it keeps under `digits`, the number mapping, or
/// redacted like what stands beside it. The pass reads the sites redacted.
pub(crate) fn rewrite(
    raw: &[u8],
    digits: impl Fn(&[u8]) -> Vec<u8>,
    pass: impl Fn(&[u8]) -> Vec<u8>,
) -> Vec<u8> {
    let sites = sites(raw);
    if sites.is_empty() {
        return pass(raw);
    }
    let mut masked = raw.to_vec();
    sites.iter().for_each(|site| site.write(&redacted(&site.bytes), &mut masked));
    let mut out = pass(&masked);
    if out.len() != raw.len() {
        return out;
    }
    for site in sites {
        out[site.span()].copy_from_slice(&raw[site.span()]);
        let mapped = site.uui.as_ref().and_then(|uui| uui.mapped(&digits));
        let mapped = mapped.map(String::into_bytes);
        site.write(&mapped.unwrap_or_else(|| redacted(&site.bytes)), &mut out);
    }
    out
}

/// Whether `value`, a correlation token, is a User-to-User value: it holds
/// one of the document's `payloads` whole.
pub(crate) fn is_value(value: &str, payloads: &HashSet<&str>) -> bool {
    Uui::all_of(value).iter().any(|uui| payloads.contains(uui.payload.as_str()))
}

/// `payload` redacted: hex digits alone become zeros; in any other payload a
/// digit becomes `0`, a letter, a control character but a blank and a byte of
/// a non-ASCII character `x`.
pub(crate) fn redacted(payload: &[u8]) -> Vec<u8> {
    let hex = payload.iter().all(u8::is_ascii_hexdigit);
    let masked = |b: &u8| match b {
        _ if hex || b.is_ascii_digit() => b'0',
        b'\t' | b'\r' | b'\n' | b' '..=b'~' if !b.is_ascii_alphabetic() => *b,
        _ => b'x',
    };
    payload.iter().map(masked).collect()
}

/// Every User-to-User value of `raw`, decoded (module doc).
fn values(raw: &[u8]) -> Vec<Vec<Spelt>> {
    let mut out = Vec::new();
    let (mut at, mut quoted) = (0, false);
    while at < raw.len() {
        let found = value_at(raw, at, quoted);
        let end = found.as_ref().and_then(|value| value.last()).map_or(at + 1, |last| last.at.end);
        for b in &raw[at..end] {
            quoted = *b != b'\n' && quoted != (*b == b'"');
        }
        at = end;
        out.extend(found);
    }
    out
}

/// The value whose name opens at `at`, `quoted` whether a string quoted on
/// the line is open there.
fn value_at(raw: &[u8], at: usize, quoted: bool) -> Option<Vec<Spelt>> {
    let mut i = at;
    for wanted in NAME {
        i = Spelt::read(raw, i).filter(|s| s.byte.to_ascii_lowercase() == *wanted)?.at.end;
    }
    i += raw[i..].iter().take_while(|b| matches!(b, b' ' | b'\t')).count();
    let mark = Spelt::read(raw, i).filter(|s| matches!(s.byte, b':' | b'='))?;
    let (from, opener) = (mark.at.end, opener(raw, at));
    let line_head = opener.as_ref().is_none_or(|s| s.byte == b'\n');
    if line_head && mark.byte == b':' {
        let end = (from..raw.len()).find(|&i| line_ends(raw, i)).unwrap_or(raw.len());
        return Some((from..end).map(|i| Spelt { byte: raw[i], at: i..i + 1 }).collect());
    }
    let depth = opener.as_ref().map_or(0, Spelt::depth).min(mark.depth());
    let entity = |end: usize| {
        let ahead = end.checked_sub(b"&amp;".len()).map(|start| &raw[start..end]);
        ahead.is_some_and(|ahead| ahead.eq_ignore_ascii_case(b"&amp;"))
    };
    let parameter = opener.is_some_and(|s| s.byte == b';' && !entity(s.at.end));
    let ends = if parameter { &b"&<>;?"[..] } else { &b"&<>"[..] };
    Some(inline_value(raw, from, quoted, |s| ends.contains(&s.byte) && s.depth() <= depth))
}

/// What stands ahead of the name that holds `raw[at]`, its prefix left out.
fn opener(raw: &[u8], at: usize) -> Option<Spelt> {
    let in_name = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.');
    let mut i = at;
    loop {
        i = i.checked_sub(1)?;
        let spelt = Spelt::read(raw, i)?;
        if !in_name(spelt.byte) {
            return Some(spelt);
        }
    }
}

/// Whether `raw[at]` is a line break no folded line follows (RFC 3261
/// §7.3.1).
fn line_ends(raw: &[u8], at: usize) -> bool {
    raw[at] == b'\n' && !matches!(raw.get(at + 1), Some(b' ' | b'\t'))
}

/// The value that starts at `from`, decoded, up to what `ends` it outside a
/// string quoted in it, or to the quote of the string it stands in (`quoted`).
fn inline_value(
    raw: &[u8],
    from: usize,
    quoted: bool,
    ends: impl Fn(&Spelt) -> bool,
) -> Vec<Spelt> {
    const VERSION: &[u8] = b" SIP/2.0";
    let closes = |from: usize| {
        let mut rest = (from..raw.len()).take_while(|&i| !line_ends(raw, i));
        rest.any(|i| raw[i] == b'"')
    };
    let request_ends = |at: usize| {
        let end = at + VERSION.len();
        raw[at..].starts_with(VERSION)
            && (raw.len() == end
                || line_ends(raw, end)
                || (raw[end] == b'\r' && raw.len() > end + 1 && line_ends(raw, end + 1)))
    };
    let mut out: Vec<Spelt> = Vec::new();
    let mut string = false;
    while let Some(spelt) = Spelt::read(raw, out.last().map_or(from, |s| s.at.end)) {
        let at = spelt.at.start;
        let quote = raw[at] == b'"';
        let over = (quote && quoted) || (!string && ends(&spelt)) || request_ends(at);
        if over || line_ends(raw, at) {
            break;
        }
        string = if quote { !string && closes(at + 1) } else { string };
        out.push(spelt);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn redacted_text(raw: &str) -> String {
        let out = rewrite(raw.as_bytes(), <[u8]>::to_vec, <[u8]>::to_vec);
        String::from_utf8(out).expect("text")
    }

    #[test]
    fn a_payload_is_found_in_every_form_it_is_written_in() {
        for (raw, redacted) in [
            ("user-to-user : zed9\r\nX: zed9\r\n", "user-to-user : xxx0\r\nX: zed9\r\n"),
            ("User-to-User: a;x=\r\n zed9, zed9\r\n", "User-to-User: 0;x=\r\n xxx0, xxx0\r\n"),
            ("User-to-User:\r\n zed9\r\nX: zed9", "User-to-User:\r\n xxx0\r\nX: zed9"),
            ("X-User-to-User: zed9\r\n", "X-User-to-User: xxx0\r\n"),
            ("User-to-Users: zed9\r\n", "User-to-Users: zed9\r\n"),
            ("<sip:a@b?Subject=z&User-to-User=zed9>", "<sip:a@b?Subject=z&User-to-User=xxx0>"),
            ("sip:a@b?User-to-User=zed9;tag=zed9", "sip:a@b?User-to-User=xxx0;xxx=xxx0"),
            ("T sip:b?User-to-User=zed9 SIP/2.0\r\n", "T sip:b?User-to-User=xxx0 SIP/2.0\r\n"),
            ("<sip:b;User-to-User=zed9;lr?X=zed9>", "<sip:b;User-to-User=xxx0;lr?X=zed9>"),
            (
                "x=\"sip:b?User-to-User=zed9\" y=\"zed9\"",
                "x=\"sip:b?User-to-User=xxx0\" y=\"zed9\"",
            ),
            (
                "<sip:b?a=1&amp;User-to-User=zed9&amp;c=zed9>",
                "<sip:b?a=1&amp;User-to-User=xxx0&amp;c=zed9>",
            ),
            ("sip:a@b?User-to-User=%C3%A9%2", "sip:a@b?User-to-User=%78%78%0"),
            ("<sip:a@b?User-to-User=zed9;x=zed9>;zed9", "<sip:a@b?User-to-User=xxx0;x=xxx0>;zed9"),
            ("<sip:a@b?User-to-User=\"z 9\">;zed9", "<sip:a@b?User-to-User=\"x 0\">;zed9"),
            ("\"sip:a@b?User-to-User=zed9\" zed9", "\"sip:a@b?User-to-User=xxx0\" zed9"),
            (
                "<sip:a@b?X=%3Csip:c%3FUser-to-User%3Dzed9%26Y%3Dzed9%3E&Z=zed9>",
                "<sip:a@b?X=%3Csip:c%3FUser-to-User%3Dxxx0%26Y%3Dzed9%3E&Z=zed9>",
            ),
        ] {
            assert_eq!(redacted_text(raw), redacted, "{raw}");
        }
        for short in ["User-to-User", "User-to-User:", "?User-to-User=", "User-to-User: \r\n"] {
            assert_eq!(redacted_text(short), short);
        }
    }

    #[test]
    fn the_spans_are_the_payloads_and_what_stands_beside_them() {
        let raw = "User-to-User: 04ab;ref=15553334444, \"zed9\"\r\n?User-to-User=%30a%3Bref%3D5";
        let spans = spans(raw.as_bytes());
        let texts: Vec<&str> = spans.into_iter().map(|span| &raw[span]).collect();
        assert_eq!(texts, ["04ab", "ref=15553334444", "zed9", "%30a", "ref%3D5"]);
    }

    /// A payload keeps what it says where every number of it is mapped, and
    /// one number the mapping leaves redacts it whole.
    #[test]
    fn a_payload_of_numbers_is_mapped_in_place() {
        let digits =
            |said: &[u8]| String::from_utf8_lossy(said).replace("5552", "0009").into_bytes();
        for (raw, written) in [
            ("User-to-User: 0435353532;encoding=hex", "User-to-User: 0430303039;encoding=hex"),
            ("User-to-User: +5552|5552;encoding=text", "User-to-User: +0009|0009;encoding=text"),
            (
                "sip:a?User-to-User=%2B5552%3Bencoding%3Dtext",
                "sip:a?User-to-User=%2B0009%3Bencoding%3Dtext",
            ),
            ("User-to-User: +5552|5553;encoding=text", "User-to-User: +0000|0000;encoding=text"),
            ("User-to-User: 5552|12;encoding=text", "User-to-User: 0000|00;encoding=text"),
            (
                "User-to-User: KzU1NTI1NTUy;encoding=base64",
                "User-to-User: KzAwMDkwMDA5;encoding=base64",
            ),
        ] {
            let out = rewrite(raw.as_bytes(), digits, <[u8]>::to_vec);
            assert_eq!(String::from_utf8_lossy(&out), written, "{raw}");
        }
    }
}
