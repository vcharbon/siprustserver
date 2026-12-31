//! The state of each source a context holds, one entry per SSRC, bounded.

use std::collections::BTreeMap;
use std::num::NonZeroU16;

use rtp_wire::Ssrc;

use crate::refusal::Refusal;

/// The sources of a context. A source takes its place when its first packet
/// is taken and keeps it as long as the context lives, and in the one a new
/// key makes of it: forgetting one would
/// open its past packets to replay, or its past indices to reuse.
#[derive(Debug)]
pub(crate) struct Sources<S> {
    held: BTreeMap<Ssrc, S>,
    max: NonZeroU16,
}

impl<S> Sources<S> {
    /// The same sources under a new key, each with the state `carry` gives it.
    /// They keep their places.
    pub(crate) fn carried(&self, carry: impl Fn(&S) -> S) -> Self {
        let held = self.held.iter().map(|(ssrc, state)| (*ssrc, carry(state))).collect();
        Self { held, max: self.max }
    }
}

impl<S: Default> Sources<S> {
    pub(crate) const fn new(max: NonZeroU16) -> Self {
        Self { held: BTreeMap::new(), max }
    }

    /// The state of `ssrc`, `None` for a new source a place is left for.
    pub(crate) fn find(&self, ssrc: Ssrc) -> Result<Option<&S>, Refusal> {
        let held = self.held.get(&ssrc);
        if held.is_none() && self.held.len() >= usize::from(self.max.get()) {
            return Err(Refusal::TooManySources);
        }
        Ok(held)
    }

    /// The state of `ssrc`, which [`find`](Self::find) let in, for the packet
    /// just taken to be recorded.
    pub(crate) fn take(&mut self, ssrc: Ssrc) -> &mut S {
        self.held.entry(ssrc).or_default()
    }

    pub(crate) fn len(&self) -> usize {
        self.held.len()
    }
}
