//! The body checks: the anonymised document must frame its body parts and
//! name them as the raw one did.
//!
//! - **Framing.** Datagram by datagram, every body part keeps its media type
//!   and, as written, the fields a reader of it decides on: its framing
//!   parameters (`boundary`, `charset`, `type`, `version`), its length, its
//!   codings, its MIME version, its language, its disposition type and
//!   `handling`. A part whose datagram lost or gained a part counts too.
//! - **References.** Every `cid:` or `mid:` URI and every media type `start`
//!   that named a part's `Content-ID` in the raw datagram names one of its
//!   parts in the anonymised datagram, and the document's distinct
//!   Content-IDs stay as many.
//!
//! Each defect is counted, never shown.

use std::collections::HashSet;

use crate::identities::{self, bodies::BodyPart};
use crate::model::Flows;
use crate::rewrite::params;

/// The head fields compared whole.
const WHOLE: &[&str] = &[
    "content-length",
    "content-transfer-encoding",
    "content-encoding",
    "mime-version",
    "content-language",
];

/// The media type parameters compared.
const FRAMING: &[&str] = &["boundary", "charset", "type", "version"];

/// How many body parts lost a field a reader decides on, datagram by
/// datagram of `raw` against `anonymised`.
pub fn framing_changed(raw: &Flows, anonymised: &Flows) -> usize {
    pairs(raw, anonymised)
        .map(|(before, after)| {
            let (a, b) = (identities::body_parts(&before), identities::body_parts(&after));
            let unpaired = a.len().abs_diff(b.len());
            let changed =
                a.iter().zip(&b).filter(|(x, y)| framing(x, &before) != framing(y, &after)).count();
            unpaired + changed
        })
        .sum()
}

/// How many references no longer name the part they named, and whether the
/// document's distinct Content-IDs dropped (counted once).
pub fn broken(raw: &Flows, anonymised: &Flows) -> usize {
    let (mut ids_before, mut ids_after) = (HashSet::new(), HashSet::new());
    let mut broken = 0;
    for (before, after) in pairs(raw, anonymised) {
        let (named_before, refs_before) = names_and_references(&before);
        let (named_after, refs_after) = names_and_references(&after);
        broken += refs_before.len().abs_diff(refs_after.len());
        broken += refs_before
            .iter()
            .zip(&refs_after)
            .filter(|(b, a)| named_before.contains(*b) && !named_after.contains(*a))
            .count();
        ids_before.extend(named_before);
        ids_after.extend(named_after);
    }
    broken + usize::from(ids_after.len() < ids_before.len())
}

/// Every datagram of `raw` beside its anonymised copy.
fn pairs<'a>(
    raw: &'a Flows,
    anonymised: &'a Flows,
) -> impl Iterator<Item = (Vec<u8>, Vec<u8>)> + 'a {
    raw.legs
        .iter()
        .zip(&anonymised.legs)
        .flat_map(|(b, a)| b.msgs.iter().zip(&a.msgs))
        .map(|(b, a)| (crate::model::wire(b), crate::model::wire(a)))
}

/// What a reader of `part` decides on, as written in `raw` (module doc).
fn framing(part: &BodyPart, raw: &[u8]) -> Vec<Vec<u8>> {
    let mut out = vec![part.media_type.clone().into_bytes()];
    for (name, span) in &part.headers {
        let value = &raw[span.clone()];
        let name = name.to_ascii_lowercase();
        if WHOLE.contains(&name.as_str()) {
            out.push(value.to_vec());
        } else if name == "content-type" {
            let read = params::spanned(value);
            for p in FRAMING {
                out.push(read.value_of(value, p).map_or_else(Vec::new, |r| value[r].to_vec()));
            }
        } else if name == "content-disposition" {
            let read = params::spanned(value);
            out.push(value[read.lead.clone()].to_ascii_lowercase());
            out.push(read.value_of(value, "handling").map_or_else(Vec::new, |r| value[r].to_vec()));
        }
    }
    out
}

/// The Content-IDs of a datagram's parts, and its references in wire order,
/// each as the id it names: angle brackets and quotes aside, a URI
/// percent-decoded (RFC 2392 §2).
fn names_and_references(raw: &[u8]) -> (HashSet<Vec<u8>>, Vec<Vec<u8>>) {
    let mut named = HashSet::new();
    let mut references = Vec::new();
    for part in identities::body_parts(raw) {
        for (name, span) in &part.headers {
            if name.eq_ignore_ascii_case("Content-ID") {
                named.insert(bare(&raw[span.clone()]).to_vec());
            }
        }
    }
    // The media type of the message and of every part head.
    for line in raw.split(|b| *b == b'\n') {
        let lower = line.to_ascii_lowercase();
        let is_type = lower.starts_with(b"content-type:") || lower.starts_with(b"c:");
        if is_type {
            let value = &line[line.iter().position(|b| *b == b':').map_or(0, |c| c + 1)..];
            references.extend(start_of(value));
        }
    }
    references.extend(uris(raw));
    (named, references)
}

/// The id a media type's `start` parameter names, if stated.
fn start_of(value: &[u8]) -> Option<Vec<u8>> {
    params::spanned(value).value_of(value, "start").map(|r| bare(&value[r]).to_vec())
}

/// Every `cid:` URI of `raw` and the content part of every `mid:` URI, as
/// the ids they name.
fn uris(raw: &[u8]) -> Vec<Vec<u8>> {
    let lower = raw.to_ascii_lowercase();
    let delimiter =
        |b: &u8| matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'<' | b'>' | b'"' | b',' | b';');
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(p) = lower[at..].windows(3).position(|w| w == b"id:").map(|p| at + p) {
        at = p + 3;
        let scheme = p.checked_sub(1).map(|s| lower[s]);
        let opens = p < 2 || delimiter(&lower[p - 2]);
        if !opens || !matches!(scheme, Some(b'c' | b'm')) {
            continue;
        }
        let end = raw[at..].iter().position(delimiter).map_or(raw.len(), |e| at + e);
        let id = &raw[at..end];
        let id = if scheme == Some(b'm') {
            match id.iter().position(|b| *b == b'/') {
                Some(slash) => &id[slash + 1..],
                None => continue,
            }
        } else {
            id
        };
        out.push(percent_decoded(id));
    }
    out
}

/// `value` without blanks, quotes and angle brackets around it.
fn bare(value: &[u8]) -> &[u8] {
    let value = value.trim_ascii();
    let value = value.strip_prefix(b"\"").and_then(|v| v.strip_suffix(b"\"")).unwrap_or(value);
    value.strip_prefix(b"<").and_then(|v| v.strip_suffix(b">")).unwrap_or(value)
}

/// `id` with every `%XX` escape decoded.
fn percent_decoded(id: &[u8]) -> Vec<u8> {
    let hex = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::with_capacity(id.len());
    let mut i = 0;
    while i < id.len() {
        let escape =
            (id[i] == b'%').then(|| Some((hex(*id.get(i + 1)?)?, hex(*id.get(i + 2)?)?))).flatten();
        match escape {
            Some((hi, lo)) => {
                out.push((hi << 4) | lo);
                i += 3;
            }
            None => {
                out.push(id[i]);
                i += 1;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reference_names_the_id_it_spells_percent_decoded() {
        let raw = b"Geolocation: <cid:loc%40one@h.zz>\r\nCall-Info: <mid:m1@h.zz/part%31@h.zz>\r\n\
                    X-Acid: id:nothing\r\n";
        assert_eq!(uris(raw), [b"loc@one@h.zz".to_vec(), b"part1@h.zz".to_vec()]);
    }

    #[test]
    fn a_start_names_the_bare_id() {
        assert_eq!(
            start_of(b" multipart/related;type=\"application/sdp\";start=\"<root@h.zz>\""),
            Some(b"root@h.zz".to_vec())
        );
    }
}
