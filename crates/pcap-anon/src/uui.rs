//! The User-to-User payload (RFC 7433), in the `User-to-User` header or the
//! escaped `?User-to-User=` URI header, and how the tool reads it
//! ([`UuiEncoding`]): hex as bytes, text as its own, base64 as the text it
//! decodes to. A payload keeps what it says only where that is numbers alone,
//! each one mapped ([`Uui::mapped`]), behind a protocol discriminator byte at
//! most; any other is redacted whole where it stands ([`sites`]), and so is
//! every parameter beside it but the three the RFC and the ISDN package
//! define ([`standard`]), and every bare token. The hex
//! rewrite goes through a byte substitution that keeps the width: same-width
//! fakes keep the hex the same length. A byte the substitution leaves keeps
//! its own hex characters; a rewritten one takes the case the payload was
//! written in.

use std::ops::Range;

use crate::plan::MIN_KEY_WIDTH;
use crate::rewrite::params;

pub(crate) mod sites;

/// One User-to-User payload, its quotes left out, and how it is read.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Uui {
    pub payload: String,
    pub encoding: UuiEncoding,
}

/// How a User-to-User payload is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UuiEncoding {
    /// Pairs of hex digits, whatever the payload states but text or base64.
    /// With no `encoding` the package's default holds (RFC 7433 §4), hex for
    /// the ISDN package (RFC 7434 §9), which a value naming no package is of.
    Hex,
    /// The bytes themselves, as `ascii` or `text` states.
    Text,
    /// The text a stated `base64` payload decodes to ([`crate::encoded`]).
    Base64,
    /// A payload the tool does not read.
    Unread,
}

impl Uui {
    /// Every payload of a User-to-User value (RFC 7433 §4.1: a comma-separated
    /// list, each `payload;encoding=hex;…`, the payload a token or a quoted
    /// string), in the header form or the percent-decoded URI-header form.
    pub fn all_of(value: &str) -> Vec<Uui> {
        elements(value.as_bytes())
            .into_iter()
            .filter(|e| !e.beside)
            .map(|e| Uui::of(&value[e.at], e.encoding.as_deref()))
            .collect()
    }

    /// `payload` as read under the `encoding` it states, lowercase.
    fn of(payload: &str, encoding: Option<&str>) -> Uui {
        let encoding = match encoding {
            Some("ascii" | "text") => UuiEncoding::Text,
            Some("base64") if crate::encoded::Text::of(payload).is_some() => UuiEncoding::Base64,
            _ if decode(payload).is_some() => UuiEncoding::Hex,
            _ => UuiEncoding::Unread,
        };
        Uui { payload: payload.to_string(), encoding }
    }

    /// Every maximal digit run the payload carries as text; none for one the
    /// tool does not read.
    pub fn digit_runs(&self) -> Vec<String> {
        match self.encoding {
            UuiEncoding::Hex => digit_runs(&self.payload),
            UuiEncoding::Text => text_digit_runs(&self.payload),
            UuiEncoding::Base64 => crate::encoded::Text::of(&self.payload)
                .map(|t| text_digit_runs_of(&t.text))
                .unwrap_or_default(),
            UuiEncoding::Unread => Vec::new(),
        }
    }

    /// The payload, as wide, with the numbers it says passed through
    /// `digits`; `None` where it says anything else, or a number `digits`
    /// leaves as it is, and is redacted.
    pub fn mapped(&self, digits: impl Fn(&[u8]) -> Vec<u8>) -> Option<String> {
        let rw = |said: &[u8]| {
            let to = digits(said);
            (to.len() == said.len() && numbers_alone(said) && every_number_differs(said, &to))
                .then_some(to)
        };
        match self.encoding {
            UuiEncoding::Hex => {
                let to = rw(&decode(&self.payload)?)?;
                rewrite(&self.payload, |_| to.clone())
            }
            UuiEncoding::Text => String::from_utf8(rw(self.payload.as_bytes())?).ok(),
            UuiEncoding::Base64 => {
                let text = crate::encoded::Text::of(&self.payload)?;
                let to = text.encode(&rw(&text.text)?);
                (to.len() == self.payload.len()).then_some(to)
            }
            UuiEncoding::Unread => None,
        }
    }
}

/// Whether a decoded payload says numbers and nothing else: text
/// ([`is_text`]) without a letter, each of whose digit runs is wide enough to
/// map. Narrower groups are a number written in pieces, which no key maps.
fn numbers_alone(said: &[u8]) -> bool {
    let runs = text_digit_runs_of(said);
    is_text(said)
        && !said.iter().any(u8::is_ascii_alphabetic)
        && !runs.is_empty()
        && runs.iter().all(|run| run.len() >= MIN_KEY_WIDTH)
}

/// Whether `to`, as wide as `said`, writes every digit run of it otherwise.
fn every_number_differs(said: &[u8], to: &[u8]) -> bool {
    text_digit_runs_of(said).iter().zip(text_digit_runs_of(to)).all(|(from, to)| *from != to)
}

/// One stretch of a User-to-User value the rewrite reaches: a payload, its
/// quotes left out, with the encoding stated for it, lowercase, or what
/// stands beside one, whole.
struct Element {
    at: Range<usize>,
    encoding: Option<String>,
    beside: bool,
}

/// The elements of a User-to-User `value` in order, the empty ones left out.
fn elements(value: &[u8]) -> Vec<Element> {
    let mut out = Vec::new();
    for entry in comma_entries(value) {
        let text = &value[entry.clone()];
        let read = params::spanned(text);
        let encoding = read.value_of(text, "encoding").map(|at| {
            let stated = String::from_utf8_lossy(&text[at]).to_ascii_lowercase();
            stated.trim_matches('"').to_string()
        });
        let beside = read.params.iter().filter(|param| !standard(text, param)).map(|param| {
            let end = param.value.as_ref().map_or(param.name.end, |value| value.end);
            Element { at: param.name.start..end, encoding: None, beside: true }
        });
        let payload = Element { at: unquoted(text, read.lead.clone()), encoding, beside: false };
        out.extend(
            std::iter::once(payload)
                .chain(beside)
                .filter(|e| !e.at.is_empty())
                .map(|e| Element { at: entry.start + e.at.start..entry.start + e.at.end, ..e }),
        );
    }
    out
}

/// Whether `param` of `text` is `encoding`, `purpose` or `content` (RFC 7433
/// §4.1, RFC 7434 §9) and states a token, quoted or not, of two digits at
/// most: a wider number is no name of a package or an encoding.
fn standard(text: &[u8], param: &params::Param) -> bool {
    let name = &text[param.name.clone()];
    let value = param.value.clone().map_or(&[][..], |value| &text[unquoted(text, value)]);
    let token = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.');
    ["encoding", "purpose", "content"].iter().any(|n| name.eq_ignore_ascii_case(n.as_bytes()))
        && !value.is_empty()
        && value.iter().all(token)
        && value.iter().filter(|b| b.is_ascii_digit()).count() <= 2
}

/// The stretches of `value` between the commas outside a quoted string.
fn comma_entries(value: &[u8]) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    let (mut start, mut quoted, mut escaped) = (0, false, false);
    for (i, b) in value.iter().enumerate() {
        match b {
            _ if escaped => escaped = false,
            b'\\' if quoted => escaped = true,
            b'"' => quoted = !quoted,
            b',' if !quoted => {
                out.push(start..i);
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(start..value.len());
    out
}

/// `span` of `text` inside the quotes that open and close it, if they do.
fn unquoted(text: &[u8], span: Range<usize>) -> Range<usize> {
    let quotes = span.len() >= 2 && text[span.start] == b'"' && text[span.end - 1] == b'"';
    if quotes {
        span.start + 1..span.end - 1
    } else {
        span
    }
}

/// The decoded payload; `None` unless the text is an even number of hex
/// digits.
pub fn decode(hex: &str) -> Option<Vec<u8>> {
    if hex.is_empty() || !hex.len().is_multiple_of(2) || !hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok()).collect()
}

/// Whether a decoded payload is text: printable ASCII and line breaks behind
/// an optional one-byte protocol discriminator. Anything else is a binary
/// payload the anonymiser does not understand.
pub fn is_text(bytes: &[u8]) -> bool {
    let printable = |b: &u8| (0x20..0x7f).contains(b) || matches!(b, b'\r' | b'\n' | b'\t');
    let body =
        bytes.get(1..).filter(|_| bytes.first().is_some_and(|b| !printable(b))).unwrap_or(bytes);
    !body.is_empty() && body.iter().all(printable)
}

/// Every maximal ASCII digit run of the decoded payload, in order.
pub fn digit_runs(hex: &str) -> Vec<String> {
    decode(hex).map(|bytes| text_digit_runs_of(&bytes)).unwrap_or_default()
}

/// Every maximal ASCII digit run of an `ascii`/`text` payload — the text is
/// the bytes.
pub fn text_digit_runs(text: &str) -> Vec<String> {
    text_digit_runs_of(text.as_bytes())
}

fn text_digit_runs_of(bytes: &[u8]) -> Vec<String> {
    bytes
        .split(|b| !b.is_ascii_digit())
        .filter(|run| !run.is_empty())
        .map(|run| String::from_utf8(run.to_vec()).expect("digits are ASCII"))
        .collect()
}

/// The payload with its decoded bytes passed through `rw` and re-encoded;
/// `None` when the text is not hex or `rw` changed the width.
pub fn rewrite(hex: &str, rw: impl Fn(&[u8]) -> Vec<u8>) -> Option<String> {
    let bytes = decode(hex)?;
    let rewritten = rw(&bytes);
    if rewritten.len() != bytes.len() {
        return None;
    }
    let upper = !hex.bytes().any(|b| b.is_ascii_lowercase());
    let mut out = String::with_capacity(hex.len());
    for (i, (before, after)) in bytes.iter().zip(&rewritten).enumerate() {
        if before == after {
            out.push_str(&hex[2 * i..2 * i + 2]);
        } else if upper {
            out.push_str(&format!("{after:02X}"));
        } else {
            out.push_str(&format!("{after:02x}"));
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hex_payload_decodes_lists_its_digit_runs_and_rewrites_in_its_own_case() {
        // `\x04` then a national number, then a label.
        let hex = "04303232333435363738e2f3";
        assert_eq!(decode(hex).unwrap(), b"\x04022345678\xe2\xf3");
        let ascii = "043032323334353637384142";
        assert_eq!(digit_runs(hex), vec!["022345678"]);
        assert_eq!(digit_runs("04303132AB3334"), vec!["012", "34"]);
        assert_eq!(decode("0430"), Some(vec![4, 48]));
        assert_eq!(decode("043"), None);
        assert_eq!(decode("04zz"), None);
        assert_eq!(decode(""), None);
        assert!(digit_runs("xyz").is_empty());
        assert_eq!(text_digit_runs("ab00835123456789cd|2210"), vec!["00835123456789", "2210"]);

        let swap =
            |b: &[u8]| String::from_utf8_lossy(b).replace("22345678", "00098273").into_bytes();
        assert_eq!(rewrite(ascii, swap).unwrap(), "043030303039383237334142");
        // Untouched bytes keep their own characters; rewritten ones follow
        // the payload's case (upper unless a lowercase letter is present).
        let upper = "04303232333435363738E2F3";
        let out = rewrite(upper, |b| {
            let mut v = b.to_vec();
            v[1] = b'\xab';
            v
        })
        .unwrap();
        assert_eq!(out, "04AB3232333435363738E2F3");
        assert_eq!(rewrite(hex, |b| b[1..].to_vec()), None, "a width change is refused");
        assert_eq!(rewrite("nothex", <[u8]>::to_vec), None);
    }
}
