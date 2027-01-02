//! The names of the lines of a session description, each rewritten where a
//! line names it ([`crate::rewrite::media_names`]) and nowhere else: a word
//! a canonical name or a label spells is a codec, a candidate type or a
//! header's vocabulary elsewhere. A name is cut into its words and hosts,
//! its numbers mapped like any number, and each takes the fake the names
//! pass gives it, so one name has one fake on every line and in the head.

use std::ops::Range;

use crate::identities::names::dotted_name;
use crate::identities::BodyTypes;
use crate::rewrite::{addresses, media_names};

use super::names::NamePass;

/// `out`, the datagram `raw` as the other passes left it, with every value a
/// description of `raw` names rewritten from what `raw` writes there.
pub(super) fn rewrite(
    raw: &[u8],
    out: &mut [u8],
    types: &BodyTypes,
    names: &NamePass,
    digits: impl Fn(&[u8]) -> Vec<u8>,
) {
    if raw.len() != out.len() {
        return;
    }
    for span in media_names::spans(raw, types) {
        let to = value(&raw[span.clone()], names, &digits);
        out[span].copy_from_slice(&to);
    }
}

/// One named value rewritten, its width kept.
fn value(written: &[u8], names: &NamePass, digits: impl Fn(&[u8]) -> Vec<u8>) -> Vec<u8> {
    if names.keeps(written) {
        return written.to_vec();
    }
    let value = digits(written);
    let literals = addresses::literals(&value);
    let mut out = Vec::with_capacity(value.len());
    let mut i = 0;
    while i < value.len() {
        if let Some(&(_, end)) = literals.iter().find(|(start, _)| *start == i) {
            out.extend(names.literal(&value[i..end]));
            i = end;
            continue;
        }
        if escape(&value, i).is_some() {
            out.extend_from_slice(&value[i..i + 3]);
            i += 3;
            continue;
        }
        let next = literals.iter().map(|(start, _)| *start).find(|start| *start > i);
        let end = i + value[i..next.unwrap_or(value.len())]
            .iter()
            .take_while(|b| token_byte(**b))
            .count();
        if end == i {
            out.push(value[i]);
            i += 1;
            continue;
        }
        out.extend(match class(&value, i..end) {
            Some(class) => names.word(class, &value[i..end]),
            None => value[i..end].to_vec(),
        });
        i = end;
    }
    out
}

fn token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_') || b >= 0x80
}

/// The byte the percent escape at `at` spells, if one stands there.
fn escape(value: &[u8], at: usize) -> Option<u8> {
    let hex = value.get(at + 1..at + 3).filter(|_| value[at] == b'%')?;
    let hex = std::str::from_utf8(hex).ok().filter(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))?;
    u8::from_str_radix(hex, 16).ok()
}

/// The class of names the token `value[at]` is of: a host behind a `@` or an
/// authority's `//`, or a dotted name; a text otherwise. None for the scheme
/// of a URI and the name of one of its parameters.
fn class(value: &[u8], at: Range<usize>) -> Option<&'static str> {
    let before = match at.start {
        0 => None,
        start if start >= 3 => escape(value, start - 3).or(Some(value[start - 1])),
        start => Some(value[start - 1]),
    };
    let after = value.get(at.end).map(|b| escape(value, at.end).unwrap_or(*b));
    let token = String::from_utf8_lossy(&value[at.clone()]);
    let scheme =
        after == Some(b':') && (value[at.end..].starts_with(b"://") || media_names::scheme(&token));
    let parameter = matches!(before, Some(b'?' | b'&' | b';')) && after == Some(b'=');
    let authority = value[..at.start].ends_with(b"//");
    match () {
        () if scheme || parameter => None,
        () if before == Some(b'@') || authority || dotted_name(&token) => Some("host"),
        () => Some("text"),
    }
}
