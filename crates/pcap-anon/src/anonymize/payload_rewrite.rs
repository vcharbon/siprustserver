//! The encoded payloads the number pass rewrites decoded: a PASSporT payload
//! segment ([`crate::passport`]) and a hex User-to-User payload
//! ([`crate::uui`]). Each is decoded, passed through the digit mapping and
//! re-encoded at its width, one more same-width substitution of the whole
//! payload. A hex payload that decodes to no text is redacted where it stands
//! instead ([`crate::uui::sites`]). Base64 text is no payload of this kind: it
//! is read where it stands ([`crate::encoded`]).

use crate::rewrite::DigitSubs;
use crate::{passport, uui};

/// The substitutions of every payload of `passports` and of hex text `uuis`
/// the mapping changes, their decoded bytes passed through `subs`.
pub(super) fn pairs(
    passports: &[String],
    uuis: &[String],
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
    for hex in uuis {
        if let Some(to) = uui::rewrite(hex, digits) {
            push(hex, to);
        }
    }
    pairs
}
