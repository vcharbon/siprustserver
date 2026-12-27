//! The pieces a draw prints, each a word [`super::Only`] takes.

use super::{covers, vocabulary};
use crate::dims::{drawn_in, Dim};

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
/// `contact(bob):>expires`); a piece of a list, and a word of a shape, as it is.
pub(crate) fn as_drawn(piece: &str, draw: &str) -> String {
    let of_dim = |note: &str| drawn_in(note).iter().any(|dim| dim.row().word == piece);
    let notes: Vec<&str> =
        draw.split(' ').filter(|note| covers(piece, note) || of_dim(note)).collect();
    if notes.is_empty() {
        return piece.to_string();
    }
    notes.join(" ")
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
