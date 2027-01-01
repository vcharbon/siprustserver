//! Where the User-to-User payloads of a datagram stand, in the header and in
//! the escaped `?User-to-User=` URI header of a URI of any scheme: the one
//! scan the harvest, the rewrite and the leak check read, whether the
//! datagram parses or not. A payload is rewritten where it stands, to what
//! it may keep ([`Uui::mapped`]) or redacted whole; its width and the
//! parameters beside it stay, and the same characters elsewhere are
//! untouched.
//!
//! In angle brackets a URI header value runs to the `>`, a `;` or a `,`
//! written unescaped in it included; outside them those end it. A URI escaped
//! inside another's header ends at its own escaped `&` or `>`.

use std::collections::HashSet;
use std::ops::Range;

use super::{elements, Uui, UuiEncoding};

const NAME: &[u8] = b"user-to-user";

/// One byte of a value once its percent escapes are decoded, and the bytes
/// of the datagram that spell it.
#[derive(Clone)]
struct Spelt {
    byte: u8,
    at: Range<usize>,
}

impl Spelt {
    /// The byte the datagram spells at `at`, its percent escape decoded.
    fn read(raw: &[u8], at: usize) -> Option<Spelt> {
        let escape = raw.get(at + 1..at + 3).filter(|_| raw[at] == b'%');
        let byte = escape
            .filter(|hex| hex.iter().all(u8::is_ascii_hexdigit))
            .and_then(|hex| u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok());
        let plain = || raw.get(at).map(|&byte| Spelt { byte, at: at..at + 1 });
        byte.map(|byte| Spelt { byte, at: at..at + 3 }).or_else(plain)
    }

    fn escaped(&self) -> bool {
        self.at.len() > 1
    }
}

/// One payload where it stands.
pub(crate) struct Site {
    /// The payload, its escapes decoded; one that writes a letter or a digit
    /// as an escape is [`UuiEncoding::Unread`].
    pub(crate) uui: Uui,
    bytes: Vec<u8>,
    spelt: Vec<Spelt>,
}

impl Site {
    /// The bytes of the datagram the payload stands on.
    pub(crate) fn span(&self) -> Range<usize> {
        let first = self.spelt.first().map_or(0, |s| s.at.start);
        first..self.spelt.last().map_or(first, |s| s.at.end)
    }

    /// The payload, its escapes decoded.
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Writes `to`, as wide as the payload, over it in `out`, each escaped
    /// byte as an escape.
    fn write(&self, to: &[u8], out: &mut [u8]) {
        for (spelt, to) in self.spelt.iter().zip(to).filter(|(spelt, to)| spelt.byte != **to) {
            if spelt.escaped() {
                out[spelt.at.clone()].copy_from_slice(format!("%{to:02X}").as_bytes());
            } else {
                out[spelt.at.start] = *to;
            }
        }
    }
}

/// Every payload of `raw`, in order, none overlapping.
pub(crate) fn sites(raw: &[u8]) -> Vec<Site> {
    let of_value = |value: Vec<Spelt>| {
        let text: Vec<u8> = value.iter().map(|s| s.byte).collect();
        let site = |(payload, encoding): (Range<usize>, Option<String>)| {
            let (bytes, spelt) = (text[payload.clone()].to_vec(), value[payload].to_vec());
            let mut uui = Uui::of(&String::from_utf8_lossy(&bytes), encoding.as_deref());
            if spelt.iter().any(|s| s.escaped() && s.byte.is_ascii_alphanumeric()) {
                uui.encoding = UuiEncoding::Unread;
            }
            Site { uui, bytes, spelt }
        };
        let found = elements(&text).into_iter().map(|e| (e.payload, e.encoding));
        found.map(site).collect::<Vec<_>>()
    };
    values(raw).into_iter().flat_map(of_value).collect()
}

/// The span of every payload of `raw`.
pub(crate) fn payload_spans(raw: &[u8]) -> Vec<Range<usize>> {
    sites(raw).iter().map(Site::span).collect()
}

/// `raw` rewritten by `pass`, a width-keeping rewrite, outside its payloads,
/// and each payload to what it keeps under `digits`, the number mapping, or
/// redacted. The pass reads the payloads redacted.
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
    sites.iter().for_each(|site| site.write(&redacted(site.bytes()), &mut masked));
    let mut out = pass(&masked);
    if out.len() != raw.len() {
        return out;
    }
    for site in sites {
        out[site.span()].copy_from_slice(&raw[site.span()]);
        let mapped = site.uui.mapped(&digits).map(String::into_bytes);
        site.write(&mapped.unwrap_or_else(|| redacted(site.bytes())), &mut out);
    }
    out
}

/// Whether `value`, a correlation token, is a User-to-User value: it holds
/// one of the document's `payloads` whole.
pub(crate) fn is_value(value: &str, payloads: &HashSet<&str>) -> bool {
    Uui::all_of(value).iter().any(|uui| payloads.contains(uui.payload.as_str()))
}

/// `payload` redacted: hex digits alone become zeros; in any other payload a
/// digit becomes `0`, a letter and a byte of a non-ASCII character `x`.
pub(crate) fn redacted(payload: &[u8]) -> Vec<u8> {
    let hex = payload.iter().all(u8::is_ascii_hexdigit);
    let masked = |b: &u8| match b {
        _ if hex || b.is_ascii_digit() => b'0',
        b'a'..=b'z' | b'A'..=b'Z' | 0x80.. => b'x',
        _ => *b,
    };
    payload.iter().map(masked).collect()
}

/// Every User-to-User value of `raw`, decoded: each header line of that name,
/// its folded lines included, whichever part of the datagram it stands in,
/// and each escaped URI header.
fn values(raw: &[u8]) -> Vec<Vec<Spelt>> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < raw.len() {
        let Some(found) = header_value(raw, at).or_else(|| uri_header_value(raw, at)) else {
            at += 1;
            continue;
        };
        at = found.last().map_or(at, |last| last.at.end).max(at + NAME.len());
        out.push(found);
    }
    out
}

/// The value of the header line that opens at `at`.
fn header_value(raw: &[u8], at: usize) -> Option<Vec<Spelt>> {
    let opens_line = at == 0 || raw[at - 1] == b'\n';
    let named = raw.get(at..at + NAME.len()).filter(|_| opens_line)?;
    let end = at + NAME.len();
    let blanks = raw[end..].iter().take_while(|b| matches!(b, b' ' | b'\t')).count();
    let start = end + blanks + 1;
    (named.eq_ignore_ascii_case(NAME) && raw.get(start - 1) == Some(&b':')).then(|| {
        (start..header_end(raw, start)).map(|i| Spelt { byte: raw[i], at: i..i + 1 }).collect()
    })
}

/// Where the header value that starts at `from` ends: the first line break
/// no folded line follows (RFC 3261 §7.3.1).
fn header_end(raw: &[u8], from: usize) -> usize {
    let breaks = (from..raw.len()).filter(|&i| raw[i] == b'\n');
    let mut ends = breaks.filter(|&i| !matches!(raw.get(i + 1), Some(b' ' | b'\t')));
    ends.next().unwrap_or(raw.len())
}

/// The value of the URI header whose `?` or `&` stands at `at`, written as
/// such or as an escape of a URI inside another's header.
fn uri_header_value(raw: &[u8], at: usize) -> Option<Vec<Spelt>> {
    if !matches!(raw[at], b'?' | b'&' | b'%') {
        return None;
    }
    let opens = Spelt::read(raw, at).filter(|s| matches!(s.byte, b'?' | b'&'))?;
    let mut i = opens.at.end;
    let mut nested = opens.escaped();
    for (k, wanted) in NAME.iter().chain(b"=").enumerate() {
        let spelt = Spelt::read(raw, i).filter(|s| s.byte.to_ascii_lowercase() == *wanted)?;
        nested |= k == NAME.len() && spelt.escaped();
        i = spelt.at.end;
    }
    let line = raw[..at].iter().rposition(|b| *b == b'\n').map_or(0, |p| p + 1);
    let bracket = raw[line..at].iter().rev().find(|b| matches!(b, b'<' | b'>'));
    Some(uri_value(raw, i, bracket == Some(&b'<'), nested))
}

/// The URI header value that starts at `from`, decoded: up to the first byte
/// that ends it outside a string quoted unescaped (module doc). Outside
/// brackets such a string opens the value or is none.
fn uri_value(raw: &[u8], from: usize, bracketed: bool, nested: bool) -> Vec<Spelt> {
    let mut out: Vec<Spelt> = Vec::new();
    let mut quoted = false;
    let closes = |i: usize| {
        let rest = raw[i..].iter().take_while(|b| !matches!(b, b'\r' | b'\n'));
        rest.skip(1).any(|b| *b == b'"')
    };
    while let Some(spelt) = Spelt::read(raw, out.last().map_or(from, |s| s.at.end)) {
        let (at, escaped) = (spelt.at.start, spelt.escaped());
        let quote = spelt.byte == b'"' && !escaped;
        let ends = match spelt.byte {
            b'\r' | b'\n' => !escaped,
            _ if quoted => false,
            b'&' | b'>' => !escaped || nested,
            b'<' | b' ' | b'\t' => !escaped,
            b',' | b';' => !escaped && !bracketed,
            b'"' => quote && !bracketed && !(at == from && closes(at)),
            _ => false,
        };
        if ends {
            break;
        }
        quoted ^= quote && (quoted || closes(at));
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
            ("User-to-User: a;x=\r\n zed9, zed9\r\n", "User-to-User: 0;x=\r\n zed9, xxx0\r\n"),
            ("User-to-User:\r\n zed9\r\nX: zed9", "User-to-User:\r\n xxx0\r\nX: zed9"),
            ("X-User-to-User: zed9\r\n", "X-User-to-User: zed9\r\n"),
            ("<sip:a@b?Subject=z&User-to-User=zed9>", "<sip:a@b?Subject=z&User-to-User=xxx0>"),
            ("sip:a@b?User-to-User=zed9;tag=zed9", "sip:a@b?User-to-User=xxx0;tag=zed9"),
            ("sip:a@b?User-to-User=%C3%A9%2", "sip:a@b?User-to-User=%78%78%0"),
            ("<sip:a@b?User-to-User=zed9;x=zed9>;zed9", "<sip:a@b?User-to-User=xxx0;x=zed9>;zed9"),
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
    fn the_spans_are_the_payloads_alone() {
        let raw = "User-to-User: 04ab;ref=15553334444, \"zed9\"\r\n?User-to-User=%30a%3Bref%3D5";
        let spans = payload_spans(raw.as_bytes());
        let texts: Vec<&str> = spans.into_iter().map(|span| &raw[span]).collect();
        assert_eq!(texts, ["04ab", "zed9", "%30a"]);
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
