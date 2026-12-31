//! Reconciling the call map's derived entries with the call map itself, the
//! source of truth (ADR-0051 §7): a panic under the lock leaves the entries of
//! the call it was writing out of step, and that call stated (`inner`); the
//! reaper sweep runs this pass every tick to drop or add them.

use super::CallState;

/// The corrections one pass made, by kind.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Reconciled {
    /// Last-touched stamps of no resident call, dropped.
    pub orphan_stamps: u64,
    /// Resident calls with no last-touched stamp, stamped at the pass.
    pub missing_stamps: u64,
    /// Routing-index entries that name a call they are not of, dropped: the key
    /// list of a call that is gone, or a key of none of its call's.
    pub orphan_index: u64,
    /// Resident calls whose key list or keys were not theirs, indexed again.
    pub missing_index: u64,
    /// Takeover marks of no resident call, dropped.
    pub orphan_takeover: u64,
    /// Store envelopes of no resident call, dropped.
    pub orphan_envelopes: u64,
}

impl Reconciled {
    /// Whether the pass corrected nothing.
    pub fn is_clean(&self) -> bool {
        *self == Self::default()
    }
}

impl CallState {
    /// One reconcile pass at `now_ms`: each call whose write a panic cut is
    /// repaired, under a lock of its own, and no other call is read. A resident
    /// one is stamped now if it has no stamp and indexed again under the keys no
    /// other call holds; of one that is gone, every entry and mark is dropped. A
    /// key a resident call owns is never moved.
    pub fn reconcile(&self, now_ms: i64) -> Reconciled {
        let mut fixed = Reconciled::default();
        loop {
            let mut inner = self.locked();
            if !inner.repair_one(now_ms, &mut fixed) {
                return fixed;
            }
            self.publish_uncounted(&inner);
        }
    }

    /// Whether a routing-index entry names `call_ref`.
    #[cfg(test)]
    pub(crate) fn indexes(&self, call_ref: &str) -> bool {
        let inner = self.locked();
        inner.indexed.contains_key(call_ref) || inner.sip_index.values().any(|r| r == call_ref)
    }
}

/// The entries the passes of this thread read: counted in a test alone.
pub(super) mod reads {
    #[cfg(test)]
    thread_local! {
        static READ: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// One entry of a table is read.
    pub(in crate::store) fn one() {
        #[cfg(test)]
        READ.set(READ.get() + 1);
    }

    #[cfg(test)]
    pub(super) fn count() -> usize {
        READ.get()
    }
}

#[cfg(test)]
mod cut_count_tests;
#[cfg(test)]
mod tests;
