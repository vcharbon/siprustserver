//! The free pairs of the range, in the order they are handed out: the pairs
//! never handed out, lowest first, then the released ones in the order they
//! were freed. A run's ports are a function of its commands alone, and a
//! released pair carries no other session while a pair freed before it, or
//! never used, is free.

use std::collections::VecDeque;

/// The pair indices of a range of `pairs`. Every index from `high_water` up
/// is free and never handed out; every index below it is either held or in
/// `freed`, once, in the order it was freed.
#[derive(Debug, Clone)]
pub(crate) struct PortPool {
    pairs: u16,
    high_water: u16,
    freed: VecDeque<u16>,
}

impl PortPool {
    pub(crate) fn new(pairs: u16) -> Self {
        Self { pairs, high_water: 0, freed: VecDeque::new() }
    }

    /// The index [`take`](Self::take) hands out next; `None` when every pair
    /// is held.
    pub(crate) fn peek(&self) -> Option<u16> {
        if self.high_water < self.pairs {
            return Some(self.high_water);
        }
        self.freed.front().copied()
    }

    /// Hold the index [`peek`](Self::peek) names; `None` when every pair is
    /// held.
    pub(crate) fn take(&mut self) -> Option<u16> {
        if self.high_water < self.pairs {
            let index = self.high_water;
            self.high_water = index.checked_add(1)?;
            return Some(index);
        }
        self.freed.pop_front()
    }

    /// Free `index`, which the caller holds: it is handed out after every
    /// index free now.
    pub(crate) fn give(&mut self, index: u16) {
        if index < self.high_water {
            self.freed.push_back(index);
        }
    }

    /// Move the index [`peek`](Self::peek) names behind every other free
    /// index, as if it were held and freed now; `None`, changing nothing,
    /// when every pair is held.
    pub(crate) fn set_aside(&mut self) -> Option<u16> {
        let index = self.take()?;
        self.freed.push_back(index);
        Some(index)
    }

    /// How many pairs are free.
    pub(crate) fn free(&self) -> usize {
        let unreached = usize::from(self.pairs.saturating_sub(self.high_water));
        unreached.saturating_add(self.freed.len())
    }
}
