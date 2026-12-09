//! The body checks: the anonymised document must frame its bodies and name
//! its parts as the raw one did, and map every message id.
//!
//! - **Framing.** Datagram by datagram, the message head and every body part
//!   keep what a reader decides on (`part_heads::decides`): the media type and its
//!   vocabulary parameters, the length, the codings, the MIME version, the
//!   language tags, the disposition's registered words. A datagram that lost
//!   or gained a part counts each part.
//! - **References.** Every `cid:`/`mid:` URI and every `start` that named a
//!   `Content-ID` of its datagram in the raw document names, in the
//!   anonymised one, the anonymised copy of that same `Content-ID`; and the
//!   document's distinct Content-IDs stay as many.
//! - **Ids in place.** No message id keeps its left side, letters and digits
//!   as the raw one wrote them.
//!
//! The ids read are those of the raw datagram as the redaction leaves it: an
//! id inside a part the anonymiser redacts is redacted, expected nowhere.
//! Each defect is counted, never shown.

use std::collections::HashSet;

use sip_message::sniff::header_row_spans;

use crate::anonymize::bodies::redact_unknown;
use crate::anonymize::part_heads::decides;
use crate::identities::{self, BodyTypes};
use crate::model::Flows;
use crate::rewrite::message_ids::{sites, Site};

/// The message head fields a reader decides on, by their full names (the
/// compact forms read as these).
const HEAD_FIELDS: &[&str] = &[
    "content-type",
    "content-length",
    "content-encoding",
    "content-transfer-encoding",
    "mime-version",
    "content-language",
    "content-disposition",
];

/// How many heads lost something a reader decides on, datagram by datagram
/// of `raw` against `anonymised`.
pub fn framing_changed(raw: &Flows, anonymised: &Flows) -> usize {
    pairs(raw, anonymised)
        .map(|(before, after)| {
            let head = usize::from(head_framing(&before) != head_framing(&after));
            let (a, b) = (identities::body_parts(&before), identities::body_parts(&after));
            let unpaired = a.len().abs_diff(b.len());
            let changed = a
                .iter()
                .zip(&b)
                .filter(|(x, y)| part_framing(x, &before) != part_framing(y, &after))
                .count();
            head + unpaired + changed
        })
        .sum()
}

/// How many references no longer name the part they named, ids gained or
/// lost included, and whether the document's distinct Content-IDs dropped
/// (counted once); the raw datagrams read as the redaction of `types` leaves
/// them.
pub fn broken(raw: &Flows, anonymised: &Flows, types: &BodyTypes) -> usize {
    let (mut targets_before, mut targets_after) = (HashSet::new(), HashSet::new());
    let mut broken = 0;
    for (before, after) in pairs(raw, anonymised) {
        let before = redact_unknown(&before, types).0;
        let (b, a) = (Ids::of(&before), Ids::of(&after));
        broken += b.references.len().abs_diff(a.references.len());
        broken += b.targets.len().abs_diff(a.targets.len());
        for (reference, mapped) in b.references.iter().zip(&a.references) {
            let Some(k) = b.targets.iter().position(|t| t == reference) else { continue };
            if a.targets.get(k) != Some(mapped) {
                broken += 1;
            }
        }
        targets_before.extend(b.targets);
        targets_after.extend(a.targets);
    }
    broken + usize::from(targets_after.len() < targets_before.len())
}

/// How many message ids keep the left side the raw one wrote, a letter or a
/// digit in it, and how many ids one side holds that the other lacks.
pub fn ids_in_place(raw: &Flows, anonymised: &Flows, types: &BodyTypes) -> usize {
    pairs(raw, anonymised)
        .map(|(before, after)| {
            let before = redact_unknown(&before, types).0;
            let (b, a) = (sites(&before), sites(&after));
            let kept = b
                .iter()
                .zip(&a)
                .filter(|(x, y)| {
                    let left = x.decoded_left(&before);
                    left.iter().any(u8::is_ascii_alphanumeric) && left == y.decoded_left(&after)
                })
                .count();
            kept + b.len().abs_diff(a.len())
        })
        .sum()
}

/// A datagram's Content-IDs and references, in wire order, each the id it
/// spells ([`Site::id`]).
struct Ids {
    targets: Vec<Vec<u8>>,
    references: Vec<Vec<u8>>,
}

impl Ids {
    fn of(raw: &[u8]) -> Ids {
        let all: Vec<Site> = sites(raw);
        let ids =
            |target: bool| all.iter().filter(|s| s.target == target).map(|s| s.id(raw)).collect();
        Ids { targets: ids(true), references: ids(false) }
    }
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

/// What a reader decides on in the message head of `raw`.
fn head_framing(raw: &[u8]) -> Vec<Option<Vec<u8>>> {
    HEAD_FIELDS
        .iter()
        .flat_map(|name| {
            header_row_spans(raw, name).into_iter().map(move |row| {
                let line = &raw[row];
                let colon = line.iter().position(|b| *b == b':').map_or(0, |c| c + 1);
                decides(name, line[colon..].trim_ascii())
            })
        })
        .collect()
}

/// What a reader decides on in `part`, as written in `raw`: its media type
/// and every field MIME defines (a one-letter one is none).
fn part_framing(part: &identities::bodies::BodyPart, raw: &[u8]) -> Vec<Vec<u8>> {
    let mut out = vec![part.media_type.clone().into_bytes()];
    for (name, span) in part.headers.iter().filter(|(name, _)| name.len() > 1) {
        if let Some(decided) = decides(name, &raw[span.clone()]) {
            out.push(name.to_ascii_lowercase().into_bytes());
            out.push(decided);
        }
    }
    out
}
