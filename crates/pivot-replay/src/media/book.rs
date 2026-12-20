//! The numberings a leg's streams leave and take up again (§12.2,
//! `continues`), by the `ssrc` the document gives each: which player carries
//! one now, and how one stood when its player went on to another. Pure.

use std::collections::BTreeMap;

use media_harness::player::Numbering;

/// A leg's numberings, by document `ssrc`; a player is its place among the
/// leg's.
#[derive(Debug, Default)]
pub(super) struct Book {
    carried: BTreeMap<usize, u32>,
    last: BTreeMap<u32, usize>,
    left: BTreeMap<u32, Numbering>,
}

/// Where the numbering of a document `ssrc` is found.
pub(super) enum Found {
    /// The player about to play carries it.
    Here,
    /// Another player carries it.
    At(usize),
    Left(Numbering),
    /// No stream carried it.
    Nowhere,
}

impl Book {
    /// Where player `at` finds the numbering of `ssrc`.
    pub(super) fn find(&self, ssrc: u32, at: usize) -> Found {
        if self.carried.get(&at) == Some(&ssrc) {
            return Found::Here;
        }
        match self.last.get(&ssrc) {
            Some(other) if self.carried.get(other) == Some(&ssrc) => Found::At(*other),
            _ => self.left.get(&ssrc).cloned().map_or(Found::Nowhere, Found::Left),
        }
    }

    /// Player `at`, whose numbering stands at `now`, goes on to `ssrc`.
    pub(super) fn turn(&mut self, at: usize, ssrc: u32, now: Numbering) {
        if let Some(left) = self.carried.insert(at, ssrc).filter(|left| *left != ssrc) {
            self.left.insert(left, now);
        }
        self.last.insert(ssrc, at);
    }
}
