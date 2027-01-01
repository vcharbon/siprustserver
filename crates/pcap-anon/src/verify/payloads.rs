//! The check of the User-to-User payloads: each one of the anonymised
//! document is judged by what it holds and by the fakes the run wrote, never
//! by whether the rewrite reads it. One a redaction wrote holds masks alone;
//! any other holds, under one of the readings a payload has — its own
//! characters, hex, base64 — no letter and no digit run but the run's.

use crate::anonymize::Fakes;
use crate::encoded::Text;
use crate::model::Flows;
use crate::uui::{self, sites};

/// How many User-to-User payloads of `anonymised` no fake explains.
pub(super) fn unexplained(anonymised: &Flows, fakes: &Fakes) -> usize {
    let msgs = anonymised.legs.iter().flat_map(|leg| &leg.msgs);
    let left = |raw: Vec<u8>| {
        sites::sites(&raw).iter().filter(|site| !explained(site.bytes(), fakes)).count()
    };
    msgs.map(|msg| left(crate::model::wire(msg))).sum()
}

fn explained(payload: &[u8], fakes: &Fakes) -> bool {
    let masked = |b: &u8| matches!(b, b'x' | b'0') || (b.is_ascii() && !b.is_ascii_alphanumeric());
    let text = std::str::from_utf8(payload).ok();
    let readings = [
        Some(payload.to_vec()),
        text.and_then(uui::decode),
        text.and_then(Text::of).map(|read| read.text),
    ];
    payload.iter().all(masked) || readings.iter().flatten().any(|said| numbers_of(said, fakes))
}

/// Whether `said` is text without a letter, behind one discriminator byte at
/// most, whose every digit run is zeros or one the run wrote.
fn numbers_of(said: &[u8], fakes: &Fakes) -> bool {
    let printable = |b: &u8| (0x20..0x7f).contains(b);
    let body = match said {
        [first, rest @ ..] if !printable(first) => rest,
        _ => said,
    };
    !body.is_empty()
        && body.iter().all(|b| printable(b) && !b.is_ascii_alphabetic())
        && body
            .split(|b| !b.is_ascii_digit())
            .filter(|run| !run.is_empty())
            .all(|run| run.iter().all(|b| *b == b'0') || fakes.wrote_digits(run))
}
