//! The pieces of its draw a call keeps ([`Only`]), by the words a draw prints:
//! a dimension (`jitter`), what one party drew of it (`contact(bob)`), or one
//! piece of it (`decor(bob):cseq-tab`, `head:fold`, `lost-message:bye`).

use std::collections::BTreeSet;

use scenario_harness::head_quirks::{HeadQuirk, HeadQuirks};
use scenario_harness::quirk_set::Quirk as _;
use sip_net_testkit::Named;

use crate::dims::{drawn_in, Dim, TABLE};
use crate::identity::STACK_HEADERS;
use crate::payload;

mod pieces;
mod strip;

pub use pieces::pieces;
pub(crate) use pieces::{as_drawn, not_reduced};

/// The parties a word may name.
pub(crate) const PARTIES: [&str; 2] = ["alice", "bob"];

/// The word that keeps no dimension.
pub const NONE: &str = "none";

/// The names a party's part of a dimension goes by, `<name>(<party>)`.
const OF_A_PARTY: [&str; 9] =
    ["decor", "nat", "contact", "video", "codecs", "bare-final", "answers", "info", "frame"];

/// The words that take no value a table states.
const PLAIN: [&str; 16] = [
    "hdr",
    "hdr:all-chars",
    "head",
    "from-dn",
    "to-dn",
    "addr:P-Asserted-Identity",
    "route-self",
    "offer:delayed",
    "tel:ruri",
    "tel:from",
    "tel:to",
    "tel:P-Asserted-Identity",
    "tel:P-Preferred-Identity",
    "tel:refer-to",
    "tel:referred-by",
    "name",
];

/// What a call keeps of its draw: all of it, or what the words listed name.
/// Each dimension makes its whole draw first and what no word names is then
/// taken out, so the rest of the call is what it was, but for what is drawn over
/// another's: the jitter differs once a `cancel`, `refer` or `move` is taken out,
/// the digits once a `source`, `leap`, `silence` or `marker` is, and the instant
/// of a `cancel` or a `stray-late` once the call loses no message any more. The callees held
/// ([`crate::hold_callees`]) and their trains ([`crate::draw_trains`]) are no
/// dimension: they stay whatever the words.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Only(Option<&'static [String]>);

impl Only {
    /// What `words` keep: everything where there is none, no dimension for
    /// [`NONE`] alone. A word no draw prints is refused. The words are kept for
    /// the process's life.
    pub fn parse(words: &[String]) -> Result<Self, String> {
        if words.is_empty() {
            return Ok(Self(None));
        }
        if words == [NONE] {
            return Ok(Self(Some(&[])));
        }
        let known = vocabulary();
        if let Some(word) = words.iter().find(|word| !known.contains(*word)) {
            let dims: Vec<&str> = TABLE.iter().map(|row| row.word).collect();
            return Err(format!(
                "{word:?} is no word of a draw: {NONE} alone, a dimension ({}), a party's part of \
                 one (decor(bob)) or a piece (decor(bob):cseq-tab, head:fold, hdr:emoji)",
                dims.join(", ")
            ));
        }
        Ok(Self(Some(words.to_vec().leak())))
    }

    /// Whether some word names `dim`, or a part of it.
    pub(crate) fn draws(&self, dim: Dim) -> bool {
        self.0.is_none_or(|words| words.iter().any(|word| dim_of(word) == Some(dim)))
    }

    /// Whether some word names what `note` says, one of a draw's notes or the
    /// beginning of one.
    pub fn keeps(&self, note: &str) -> bool {
        let named = |word: &String| {
            covers(word, note) || dim_of(note).is_some_and(|dim| word == dim.row().word)
        };
        self.0.is_none_or(|words| words.iter().any(named))
    }

    /// The `quirks` kept of those the note `name` lists.
    fn quirks(&self, name: &str, quirks: HeadQuirks) -> HeadQuirks {
        let dropped = |q: &&HeadQuirk| !self.keeps(&format!("{name}:{}", q.label()));
        HeadQuirk::ALL.iter().filter(dropped).fold(quirks, |kept, q| kept.without(*q))
    }
}

/// The dimension `word` names or is a part of.
fn dim_of(word: &str) -> Option<Dim> {
    let whole = TABLE.iter().find(|row| row.word == word).map(|row| row.dim);
    whole.or_else(|| match word {
        "head" | "hdr" | "from-dn" | "to-dn" | "name" => Some(Dim::Payload),
        _ => drawn_in(word).first().copied(),
    })
}

/// Whether `word` is `text`, or what stands ahead of its value or its leg.
pub(crate) fn covers(word: &str, text: &str) -> bool {
    text.strip_prefix(word).is_some_and(|rest| rest.is_empty() || rest.starts_with([':', '=', '@']))
}

/// Every word [`Only`] takes.
fn vocabulary() -> BTreeSet<String> {
    let mut known: BTreeSet<String> = TABLE.iter().map(|row| row.word.to_string()).collect();
    known.extend(PLAIN.map(str::to_string));
    known.extend(STACK_HEADERS.iter().map(|(name, _)| format!("name:{name}")));
    known.extend(payload::HEADERS.iter().map(|(_, label)| format!("hdr:{label}")));
    known.extend(HeadQuirk::ALL.iter().map(|q| format!("head:{}", q.label())));
    known.extend(Named::ALL.map(crate::lost::word));
    for party in PARTIES {
        known.extend(OF_A_PARTY.iter().map(|name| format!("{name}({party})")));
        let extensions = payload::HEADERS.iter().map(|(name, _)| *name);
        let quirks = HeadQuirk::ALL.iter().map(|q| q.label());
        let pieces = extensions.filter(|name| payload::is_extension(name)).chain(quirks);
        known.extend(pieces.chain(["reason"]).map(|piece| format!("decor({party}):{piece}")));
    }
    known
}

#[cfg(test)]
mod tests;
