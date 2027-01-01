//! The state of each source a context holds, one entry per SSRC, bounded.

use std::collections::BTreeMap;
use std::num::NonZeroU16;

use rtp_wire::Ssrc;

use crate::refusal::Refusal;

/// The sources of a context, `max` at most.
///
/// A source takes its place when its first packet is taken. It keeps it as long
/// as the key: forgotten, its past packets would be open to replay, or its past
/// indices to reuse. A silent one has neither under this key, only what it goes
/// on from: it gives its place to a new source when no other is left.
#[derive(Debug)]
pub(crate) struct Sources<S> {
    held: BTreeMap<Ssrc, S>,
    silent: BTreeMap<Ssrc, Silent<S>>,
    max: NonZeroU16,
}

/// A source of a key before, with no packet taken under this one.
#[derive(Debug)]
struct Silent<S> {
    state: S,
    /// The keys since the one its last packet was taken under.
    keys: usize,
}

impl<S> Sources<S> {
    /// The same sources under a new key, each with the state `carry` gives it.
    /// They keep their places.
    pub(crate) fn carried(&self, carry: impl Fn(&S) -> S) -> Self {
        let held = self.held.iter().map(|(ssrc, state)| (*ssrc, carry(state))).collect();
        Self { held, silent: BTreeMap::new(), max: self.max }
    }

    /// The same sources under a new key, each with the state `carry` gives it
    /// and silent until [`take`](Self::take) hears it.
    pub(crate) fn silenced(&self, carry: impl Fn(&S) -> S) -> Self {
        let held = self.held.iter().map(|(ssrc, state)| (ssrc, state, 0));
        let silent = self.silent.iter().map(|(ssrc, silent)| (ssrc, &silent.state, silent.keys));
        let silent = held.chain(silent).map(|(ssrc, state, keys)| {
            (*ssrc, Silent { state: carry(state), keys: keys.saturating_add(1) })
        });
        Self { held: BTreeMap::new(), silent: silent.collect(), max: self.max }
    }

    pub(crate) fn len(&self) -> usize {
        self.held.len().saturating_add(self.silent.len())
    }

    pub(crate) fn holds(&self, ssrc: Ssrc) -> bool {
        self.held.contains_key(&ssrc) || self.silent.contains_key(&ssrc)
    }

    fn max(&self) -> usize {
        self.max.get().into()
    }

    /// Forgets the source silent for the most keys when every place is taken.
    fn make_room(&mut self) {
        if self.len() < self.max() {
            return;
        }
        let longest = self.silent.iter().max_by_key(|(_, silent)| silent.keys);
        if let Some(ssrc) = longest.map(|(ssrc, _)| *ssrc) {
            self.silent.remove(&ssrc);
        }
    }
}

impl<S: Default> Sources<S> {
    pub(crate) const fn new(max: NonZeroU16) -> Self {
        Self { held: BTreeMap::new(), silent: BTreeMap::new(), max }
    }

    /// The state of `ssrc`, `None` for a new source a place is left for, or is
    /// given up by a silent one.
    pub(crate) fn find(&self, ssrc: Ssrc) -> Result<Option<&S>, Refusal> {
        let state =
            self.held.get(&ssrc).or_else(|| self.silent.get(&ssrc).map(|silent| &silent.state));
        if state.is_none() && self.held.len() >= self.max() {
            return Err(Refusal::TooManySources);
        }
        Ok(state)
    }

    /// The state of `ssrc`, which [`find`](Self::find) let in, for the packet
    /// just taken to be recorded.
    pub(crate) fn take(&mut self, ssrc: Ssrc) -> &mut S {
        if !self.held.contains_key(&ssrc) {
            let state = self.silent.remove(&ssrc).map(|silent| silent.state);
            self.make_room();
            self.held.insert(ssrc, state.unwrap_or_default());
        }
        self.held.entry(ssrc).or_default()
    }
}
