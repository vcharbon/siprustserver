//! The envelopes of the resident calls (ADR-0055 §7) and, beside them, the
//! calls each backup backs in order: a walk over one backup's calls takes a
//! slice at a time, so its length holds the call map for none of the others.

use std::collections::{BTreeSet, HashMap};
use std::ops::Bound;

use super::inner::{shrink_idle, step};
use super::CallTopology;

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

    /// The envelope of `call_ref` is `topology`, or none. `by_ref` moves first:
    /// it says what the lists owe a call whose write was cut.
    pub(super) fn write(&mut self, call_ref: &str, topology: Option<CallTopology>) {
        let bak = topology.as_ref().map(|t| t.bak.as_str());
        if self.by_ref.get(call_ref).map(|was| was.bak.as_str()) == bak {
            if let (Some(held), Some(topology)) = (self.by_ref.get_mut(call_ref), topology) {
                *held = topology;
            }
            return;
        }
        let bak = bak.map(str::to_string);
        let was = match topology {
            Some(topology) => self.by_ref.insert(call_ref.to_string(), topology),
            None => self.by_ref.remove(call_ref),
        };
        step();
        if let Some(was) = was {
            self.unlist(call_ref, &was.bak);
            step();
        }
        if let Some(bak) = bak {
            self.by_backup.entry(bak).or_default().insert(call_ref.to_string());
        }
    }

    fn unlist(&mut self, call_ref: &str, bak: &str) {
        if let Some(backed) = self.by_backup.get_mut(bak) {
            backed.remove(call_ref);
            if backed.is_empty() {
                self.by_backup.remove(bak);
            }
        }
    }

    /// List `call_ref` again under the backup its envelope names, and under no
    /// other: every backup's list is looked at, never its calls.
    pub(super) fn relist(&mut self, call_ref: &str) {
        self.by_backup.retain(|_, backed| {
            backed.remove(call_ref);
            !backed.is_empty()
        });
        if let Some(topology) = self.by_ref.get(call_ref) {
            let backed = self.by_backup.entry(topology.bak.clone()).or_default();
            backed.insert(call_ref.to_string());
        }
    }

    /// The envelope of `call_ref`, for its counters to move: the pair it names
    /// stands as long as the call does not leave.
    pub(super) fn counters_mut(&mut self, call_ref: &str) -> Option<&mut CallTopology> {
        self.by_ref.get_mut(call_ref)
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
