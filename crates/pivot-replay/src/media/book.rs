//! The numberings a leg's streams leave and take up again (§12.2,
//! `continues`), by the `ssrc` the document gives each: which player carries
//! one now, and how one stood when its player went on to another. Pure.

use std::collections::BTreeMap;

use media_harness::player::Numbering;

/// A leg's numberings, by document `ssrc`; a player is its place among the
/// leg's. A numbering stands where its `last` player has it: one that
/// carried it before still shows it, as it was when the other took it up.
#[derive(Debug, Default)]
pub(super) struct Book {
    carried: BTreeMap<usize, u32>,
    last: BTreeMap<u32, usize>,
    left: BTreeMap<u32, Numbering>,
}

/// Where the numbering of a document `ssrc` is found.
pub(super) enum Found {
    /// The player about to play carried it last.
    Here,
    /// Another player carried it last, and still does.
    At(usize),
    Left(Numbering),
    /// No stream carried it.
    Nowhere,
}

impl Book {
    /// Where player `at` finds the numbering of `ssrc`.
    pub(super) fn find(&self, ssrc: u32, at: usize) -> Found {
        match self.last.get(&ssrc) {
            Some(last) if self.carried.get(last) == Some(&ssrc) => {
                if *last == at {
                    Found::Here
                } else {
                    Found::At(*last)
                }
            }
            _ => self.left.get(&ssrc).cloned().map_or(Found::Nowhere, Found::Left),
        }
    }

    /// Player `at`, whose numbering stands at `now`, goes on to `ssrc`.
    pub(super) fn turn(&mut self, at: usize, ssrc: u32, now: Numbering) {
        let left = self.carried.insert(at, ssrc).filter(|left| *left != ssrc);
        if let Some(left) = left.filter(|left| self.last.get(left) == Some(&at)) {
            self.left.insert(left, now);
        }
        self.last.insert(ssrc, at);
    }
}
