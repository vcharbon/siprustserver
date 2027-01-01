//! What a line of the media stack ([`super::fields::MEDIA_ATTRIBUTES`])
//! names: a person or a machine among its counters.
//!
//! - The RTP canonical name of a source (`a=ssrc:… cname:`, RFC 5576 §6.1),
//!   whole, and its stream and track labels.
//! - Each token of a `msid` (RFC 8830), on its own line or a source's, and
//!   each stream of a `msid-semantic`.
//! - A media id (`a=mid`, RFC 5888) and a member of an `a=group`, where it
//!   holds a user part, a host name or a phone number's digits: `audio` and
//!   `0` name a stream of the description, no one.
//! - In the parameters of an `a=fmtp`, a word holding a user part, a host
//!   name or a `+` number ([`named`]); and a bare digit run
//!   ([`format_number`]), which is a number only where the plan reads a phone
//!   number in it: a bit rate is as wide.
//!
//! A key, an ICE credential and a fingerprint are no such value: the line
//! that states one stays as captured ([`is_key`]).

use std::ops::Range;

use super::fields::line_at;
use crate::identities::names::dotted_name;
use crate::identities::PHONE_WIDTH;

/// Format parameters that carry a codec's configuration as hex or base64
/// (RFC 6416 §7.1, RFC 6184 §8.1, RFC 7798 §7.1), whose digits spell anything.
const CODEC_CONFIGURATION: &[&str] = &["config", "sprop-"];

/// Attributes whose value is a key, a credential or a digest of one (RFC
/// 4568, RFC 8839 §5.4, RFC 8122).
const KEY_ATTRIBUTES: &[&str] = &["crypto", "ice-ufrag", "ice-pwd", "fingerprint"];

/// Whether `line`, one line of a description, states a key. A key stated as
/// the URI to fetch it from (`k=uri:`, RFC 4566 §5.12) names a host instead.
pub(crate) fn is_key(line: &[u8]) -> bool {
    match line.strip_prefix(b"k=") {
        Some(key) => !key.get(..4).is_some_and(|method| method.eq_ignore_ascii_case(b"uri:")),
        None => attribute(line).is_some_and(|(name, _)| KEY_ATTRIBUTES.contains(&name.as_str())),
    }
}

/// Every span of `line`, one line of a description, that names a person or a
/// machine (module doc), in order.
pub(crate) fn named(line: &[u8]) -> Vec<Range<usize>> {
    let Some((name, value)) = attribute(line) else { return Vec::new() };
    let member = |span: &Range<usize>| names_someone(&line[span.clone()]);
    match name.as_str() {
        "msid" => tokens(line, value),
        "msid-semantic" => tokens(line, value).into_iter().skip(1).collect(),
        "mid" => tokens(line, value).into_iter().filter(member).collect(),
        "group" => tokens(line, value).into_iter().skip(1).filter(member).collect(),
        "ssrc" => match source_attribute(line, value) {
            Some((name, value)) => match name.as_str() {
                "cname" | "label" | "mslabel" => vec![value],
                "msid" => tokens(line, value),
                _ => named_in_format(line),
            },
            None => Vec::new(),
        },
        _ => named_in_format(line),
    }
}

/// Whether the digit run `input[start..end]` stands whole in a format
/// parameter that carries no codec configuration.
pub(crate) fn format_number(input: &[u8], start: usize, end: usize) -> bool {
    let line = line_at(input, start);
    if end - start < PHONE_WIDTH || !line.starts_with(b"a=") {
        return false;
    }
    let line_start = line.as_ptr() as usize - input.as_ptr() as usize;
    let (at, until) = (start - line_start, end - line_start);
    let edge = |b: Option<&u8>| b.is_none_or(|b| !b.is_ascii_alphanumeric());
    edge(at.checked_sub(1).and_then(|i| line.get(i)))
        && edge(line.get(until))
        && format_parameters(line).iter().any(|p| p.start <= at && until <= p.end)
}

/// The words of the format parameters of `line` that name someone.
fn named_in_format(line: &[u8]) -> Vec<Range<usize>> {
    let separator = |b: u8| b.is_ascii_whitespace() || b"=,:/\"<>()".contains(&b);
    format_parameters(line)
        .into_iter()
        .flat_map(|parameter| split(line, parameter, separator))
        .filter(|word| names_someone_in_format(&line[word.clone()]))
        .collect()
}

/// The parameters an `a=fmtp` line, or a source's `fmtp`, states behind its
/// format, those of a codec's configuration left out.
fn format_parameters(line: &[u8]) -> Vec<Range<usize>> {
    let value = attribute(line).and_then(|(name, value)| match name.as_str() {
        "fmtp" => Some(value),
        "ssrc" => source_attribute(line, value).filter(|(n, _)| n == "fmtp").map(|(_, v)| v),
        _ => None,
    });
    let Some(value) = value else { return Vec::new() };
    let Some(format) = tokens(line, value.clone()).into_iter().next() else { return Vec::new() };
    let configures = |parameter: &Range<usize>| {
        let text = line[parameter.clone()].trim_ascii_start().to_ascii_lowercase();
        CODEC_CONFIGURATION.iter().any(|name| text.starts_with(name.as_bytes()))
    };
    split(line, format.end..value.end, |b| b == b';')
        .into_iter()
        .filter(|parameter| !configures(parameter))
        .collect()
}

/// The name, lowercase, and the value of the attribute `line` states
/// (`a=<name>:<value>`, RFC 8866 §5.13).
fn attribute(line: &[u8]) -> Option<(String, Range<usize>)> {
    let rest = line.strip_prefix(b"a=")?;
    let colon = rest.iter().position(|b| *b == b':')?;
    Some((lowercase(&rest[..colon]), 2 + colon + 1..line.len()))
}

/// The name, lowercase, and the value of the source attribute an `a=ssrc`
/// value states behind its source id (RFC 5576 §4.1).
fn source_attribute(line: &[u8], value: Range<usize>) -> Option<(String, Range<usize>)> {
    let id = tokens(line, value.clone()).into_iter().next()?;
    let colon = id.end + line[id.end..value.end].iter().position(|b| *b == b':')?;
    let stated = trimmed(line, colon + 1..value.end);
    Some((lowercase(line[id.end..colon].trim_ascii()), stated))
}

/// Whether a media id or a group member names more than a stream of its
/// description.
fn names_someone(tag: &[u8]) -> bool {
    let digits = tag.split(|b| !b.is_ascii_digit()).any(|run| run.len() >= PHONE_WIDTH);
    digits || tag.contains(&b'@') || dotted_name(&String::from_utf8_lossy(tag))
}

/// Whether a word of a format parameter names someone: bare digits alone do
/// not ([`format_number`]).
fn names_someone_in_format(word: &[u8]) -> bool {
    let number = word
        .strip_prefix(b"+")
        .is_some_and(|digits| digits.len() >= PHONE_WIDTH && digits.iter().all(u8::is_ascii_digit));
    number || word.contains(&b'@') || dotted_name(&String::from_utf8_lossy(word))
}

fn lowercase(name: &[u8]) -> String {
    String::from_utf8_lossy(name).to_ascii_lowercase()
}

/// The blank-separated tokens of `line[within]`.
fn tokens(line: &[u8], within: Range<usize>) -> Vec<Range<usize>> {
    split(line, within, |b| b.is_ascii_whitespace())
}

/// The non-empty pieces of `line[within]` between its separators.
fn split(line: &[u8], within: Range<usize>, separator: impl Fn(u8) -> bool) -> Vec<Range<usize>> {
    let mut at = within.start;
    let mut out = Vec::new();
    for piece in line[within].split(|b| separator(*b)) {
        if !piece.is_empty() {
            out.push(at..at + piece.len());
        }
        at += piece.len() + 1;
    }
    out
}

/// `span` of `line` without its leading and trailing blanks.
fn trimmed(line: &[u8], span: Range<usize>) -> Range<usize> {
    let text = &line[span.clone()];
    let start = span.start + (text.len() - text.trim_ascii_start().len());
    start..(span.end - (text.len() - text.trim_ascii_end().len())).max(start)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn named_in(line: &str) -> Vec<&str> {
        named(line.as_bytes()).into_iter().map(|r| &line[r]).collect()
    }

    #[test]
    fn each_line_states_what_it_names() {
        for (line, names) in [
            ("a=ssrc:1 cname:al@pc7 ", &["al@pc7"][..]),
            ("a=ssrc:1 msid:desk cam", &["desk", "cam"]),
            ("a=ssrc:1 fmtp:96 by=al@pc7", &["al@pc7"]),
            ("a=ssrc:1", &[]),
            ("a=ssrc:15552010123 previous-ssrc:15552010124", &[]),
            ("a=msid:desk", &["desk"]),
            ("a=mid:audio", &[]),
            ("a=mid:pc7.notreal-op.zz", &["pc7.notreal-op.zz"]),
            ("a=group:BUNDLE audio v-15552010123", &["v-15552010123"]),
            ("a=fmtp:15552010123", &[]),
            ("a=fmtp:96 at=http://pc7.zz/x;n=+15552010123", &["pc7.zz", "+15552010123"]),
            ("a=ice-pwd:al@pc7.zz", &[]),
            ("m=audio 4000 RTP/AVP 0", &[]),
        ] {
            assert_eq!(named_in(line), names, "{line}");
        }
    }

    #[test]
    fn a_key_line_states_a_key_and_no_uri() {
        for line in ["k=prompt", "k=base64:bWFkZS11cA==", "a=CRYPTO:1 x inline:y", "a=ice-pwd:x"] {
            assert!(is_key(line.as_bytes()), "{line}");
        }
        for line in ["k=uri:https://pc7.notreal-op.zz/k", "a=ice-options:trickle", "a=mid:x", "c=x"]
        {
            assert!(!is_key(line.as_bytes()), "{line}");
        }
    }

    #[test]
    fn a_format_number_stands_whole_outside_a_codec_configuration() {
        let number = |line: &str| {
            let text = format!("v=0\r\n{line}\r\n");
            let at = text.find("15552010123").expect("the run");
            format_number(text.as_bytes(), at, at + 11)
        };
        assert!(number("a=fmtp:101 0-15;caller=15552010123"));
        assert!(number("a=fmtp:101 15552010123"));
        assert!(number("a=ssrc:1 fmtp:101 caller=15552010123"));
        assert!(!number("a=fmtp:99 mode=1; config=15552010123"));
        assert!(!number("a=fmtp:99 sprop-parameter-sets=Z0IA+15552010123"));
        assert!(!number("a=fmtp:101 key=ab15552010123"));
        assert!(!number("a=ssrc:15552010123 cname:x"));
    }
}
