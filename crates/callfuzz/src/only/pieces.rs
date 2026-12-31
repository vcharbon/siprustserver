//! The pieces a draw prints, each a word [`super::Only`] takes.

use super::{covers, vocabulary};
use crate::dims::{drawn_in, Dim};
use crate::out::tokens;

/// The notes a draw makes of no dimension, a callee held, its train, the cell
/// of a failover call ([`callshapes::failover::Cell`]) and what the run draws a
/// call out by ([`crate::Stretch`]), each by how it begins and how its last
/// word does.
const FIXED: [(&str, &str); 4] =
    [("held(", "late200="), ("train(", "final="), ("1st=", "by="), ("stretch:", "stretch:")];

/// What `draw` holds, in its order, each the smallest part that can be kept
/// alone. A part no word names (a header name drawn from every character, a
/// party a word does not name) stands as what holds it: its party's part, or
/// its dimension.
pub fn pieces(draw: &str) -> Vec<String> {
    let known = vocabulary();
    let mut out: Vec<String> = Vec::new();
    for note in draw.split(' ') {
        for dim in drawn_in(note) {
            for piece in of_note(dim, note, |word| known.contains(word)) {
                if !out.contains(&piece) {
                    out.push(piece);
                }
            }
        }
    }
    out
}

/// `piece` as `draw` spells it, with the value drawn (`jitter<600ms`,
/// `contact(bob):>expires`) and all else an INFO carries (`info-require`); a
/// piece of a list, and a word of a shape, as it is.
pub(crate) fn as_drawn(piece: &str, draw: &str) -> String {
    let of_dim = |note: &str| drawn_in(note).iter().any(|dim| dim.row().word == piece);
    let other_body = |note: &str| piece == "offer:delayed" && note.starts_with("offer:delayed-");
    let (mut told, mut of_info) = (Vec::new(), Vec::new());
    for note in tokens(draw) {
        if covers(piece, &note) || of_dim(&note) || other_body(&note) {
            told.append(&mut of_info);
            told.push(note);
        } else if note.starts_with("info-") {
            of_info.push(note);
        } else {
            of_info.clear();
        }
    }
    if told.is_empty() {
        return piece.to_string();
    }
    told.join(" ")
}

/// The [`FIXED`] notes of `draw`, which no word takes away.
pub(crate) fn not_reduced(draw: &str) -> Vec<String> {
    let mut words = draw.split(' ');
    let mut out = Vec::new();
    while let Some(word) = words.next() {
        let Some((_, last)) = FIXED.iter().find(|(first, _)| word.starts_with(first)) else {
            continue;
        };
        let mut note = vec![word];
        while note.last().is_some_and(|word| !word.starts_with(last)) {
            let Some(word) = words.next() else { break };
            note.push(word);
        }
        out.push(note.join(" "));
    }
    out
}

/// The pieces of `note`, a note of `dim`.
fn of_note(dim: Dim, note: &str, known: impl Fn(&str) -> bool) -> Vec<String> {
    let whole = dim.row().word;
    let (name, value) = note.split_once(':').unwrap_or((note, ""));
    let field = value.split([':', '=']).next().unwrap_or_default();
    let parts = |separators: &[char]| -> Vec<String> {
        let parts = value.split(separators).filter(|part| !matches!(*part, "" | "none"));
        parts.map(|part| format!("{name}:{part}")).collect()
    };
    let (pieces, or) = match (dim, name) {
        (Dim::Decor, _) => (parts(&['|', ',', '+']), name),
        (Dim::Payload, "head") => (parts(&['+']), whole),
        (Dim::Payload, "from-dn" | "to-dn" | "route-self") => (vec![name.to_string()], whole),
        (Dim::Payload, _) => (vec![format!("{name}:{field}")], whole),
        (Dim::Offer, "offer") if value == "invite" => (Vec::new(), whole),
        (Dim::Offer, "offer") => (vec!["offer:delayed".to_string()], whole),
        (Dim::LostMessage, _) => (note.split('@').take(1).map(str::to_string).collect(), whole),
        (Dim::Info, _) if !name.starts_with("info(") => (Vec::new(), whole),
        (Dim::Tel, _) => (vec![note.to_string()], whole),
        (
            Dim::Nat
            | Dim::Contact
            | Dim::Video
            | Dim::Codecs
            | Dim::BareFinal
            | Dim::Answers
            | Dim::Info
            | Dim::Offer,
            _,
        ) => (vec![name.to_string()], whole),
        _ => (vec![whole.to_string()], whole),
    };
    if pieces.iter().all(|piece| known(piece)) {
        return pieces;
    }
    vec![if known(or) { or } else { whole }.to_string()]
}
