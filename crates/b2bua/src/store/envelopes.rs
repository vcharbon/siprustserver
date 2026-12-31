//! The envelopes of the resident calls (ADR-0055 §7) and, beside them, the
//! calls each backup backs in order: a walk over one backup's calls takes a
//! slice at a time, so its length holds the call map for none of the others.

use std::collections::{BTreeSet, HashMap};
use std::ops::Bound;

use super::{shrink_idle, CallTopology};

/// Each resident call's envelope, by `callRef`.
#[derive(Default)]
pub(super) struct Envelopes {
    by_ref: HashMap<String, CallTopology>,
    /// The `callRef`s of `by_ref`, by the backup each envelope names.
    by_backup: HashMap<String, BTreeSet<String>>,
}

impl Envelopes {
    pub(super) fn get(&self, call_ref: &str) -> Option<&CallTopology> {
        self.by_ref.get(call_ref)
    }

    pub(super) fn len(&self) -> usize {
        self.by_ref.len()
    }

    /// The calls listed under a backup: as many as there are envelopes.
    pub(super) fn listed(&self) -> usize {
        self.by_backup.values().map(BTreeSet::len).sum()
    }

    pub(super) fn insert(&mut self, call_ref: &str, topology: CallTopology) {
        if self.by_ref.get(call_ref).is_none_or(|was| was.bak != topology.bak) {
            self.remove(call_ref);
            let backed = self.by_backup.entry(topology.bak.clone()).or_default();
            backed.insert(call_ref.to_string());
        }
        self.by_ref.insert(call_ref.to_string(), topology);
    }

    pub(super) fn remove(&mut self, call_ref: &str) {
        let Some(was) = self.by_ref.remove(call_ref) else { return };
        if let Some(backed) = self.by_backup.get_mut(&was.bak) {
            backed.remove(call_ref);
            if backed.is_empty() {
                self.by_backup.remove(&was.bak);
            }
        }
    }

    /// The envelope of `call_ref`, for its counters to move: the pair it names
    /// stands as long as the call does not leave.
    pub(super) fn counters_mut(&mut self, call_ref: &str) -> Option<&mut CallTopology> {
        self.by_ref.get_mut(call_ref)
    }

    /// Drop each envelope whose call `resident` does not name: how many.
    pub(super) fn drop_orphans(&mut self, resident: impl Fn(&str) -> bool) -> u64 {
        let before = self.by_ref.len();
        self.by_ref.retain(|call_ref, _| resident(call_ref));
        self.by_backup.retain(|_, backed| {
            backed.retain(|call_ref| resident(call_ref));
            !backed.is_empty()
        });
        (before - self.by_ref.len()) as u64
    }

    /// The next `most` calls `backup` backs, past `after` in their order.
    pub(super) fn backed_past<'a>(
        &'a self,
        backup: &str,
        after: Option<&'a str>,
        most: usize,
    ) -> impl Iterator<Item = (&'a String, &'a CallTopology)> {
        let from = after.map_or(Bound::Unbounded, Bound::Excluded);
        let backed = self.by_backup.get(backup);
        let next =
            backed.into_iter().flat_map(move |b| b.range::<str, _>((from, Bound::Unbounded)));
        next.take(most).filter_map(|call_ref| Some((call_ref, self.by_ref.get(call_ref)?)))
    }

    pub(super) fn shrink_idle(&mut self) {
        shrink_idle(&mut self.by_ref);
    }
}

#[cfg(test)]
mod tests;
