//! The encoded payloads the number pass rewrites decoded: a PASSporT payload
//! segment ([`crate::passport`]), and the hex of a User-to-User payload of
//! text ([`crate::uui`]) where a copy of it stands outside its own header:
//! the payload itself is rewritten where it stands ([`crate::uui::sites`]).
//! Each is decoded, passed through the digit mapping and re-encoded at its
//! width, one more same-width substitution of the whole payload. Base64 text
//! is no payload of this kind: it is read where it stands
//! ([`crate::encoded`]).

use crate::identities::{Uui, UuiEncoding};
use crate::rewrite::DigitSubs;
use crate::{passport, uui};

/// The substitutions of every payload of `passports` and of every `uuis` of hex text
/// the mapping changes, their decoded bytes passed through `subs`.
pub(super) fn pairs(
    passports: &[String],
    uuis: &[Uui],
    subs: &DigitSubs,
) -> Vec<(Vec<u8>, Vec<u8>)> {
    let digits = |bytes: &[u8]| subs.apply(bytes, None);
    let mut pairs = Vec::new();
    let mut push = |from: &String, to: String| {
        if to != *from {
            pairs.push((from.clone().into_bytes(), to.into_bytes()));
        }
    };
    for segment in passports {
        if let Some(to) = passport::rewrite(segment, digits) {
            push(segment, to);
        }
    }
    let text = |u: &&Uui| {
        u.encoding == UuiEncoding::Hex && uui::decode(&u.payload).is_some_and(|b| uui::is_text(&b))
    };
    for hex in uuis.iter().filter(text).map(|u| &u.payload) {
        if let Some(to) = uui::rewrite(hex, digits) {
            push(hex, to);
        }
    }
    pairs
}

/// How many of `uuis` the rewrite redacts under the number mapping `digits`,
/// one of masks alone left out.
pub(super) fn redacted(uuis: &[Uui], digits: impl Fn(&[u8]) -> Vec<u8>) -> usize {
    let masks = |u: &Uui| uui::sites::redacted(u.payload.as_bytes()) == u.payload.as_bytes();
    uuis.iter().filter(|u| u.mapped(&digits).is_none() && !masks(u)).count()
}
