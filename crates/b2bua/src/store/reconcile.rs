//! Reconciling the call map's derived entries with the call map itself, the
//! source of truth (ADR-0051 §7). A store write writes the call map last on an
//! insert and first on a removal, so a panic under the lock leaves derived
//! entries out of step with it; the reaper sweep runs this pass every tick to
//! drop or add them.

use call::call_index_keys;

use super::{CallState, Inner};

/// The corrections one pass made, by kind.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Reconciled {
    /// Last-touched stamps of no resident call, dropped.
    pub orphan_stamps: u64,
    /// Resident calls with no last-touched stamp, stamped at the pass.
    pub missing_stamps: u64,
    /// Routing-index entries of no resident call, dropped: an owner's key
    /// list, or a key naming a call that is gone.
    pub orphan_index: u64,
    /// Resident calls with no key list, indexed again.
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
    /// One reconcile pass at `now_ms`. A takeover mark of no resident call is
    /// dropped (the marks are few, so they are walked every pass). The map
    /// lengths are compared next, and the entries are walked only when one of
    /// them differs from the call map's: an orphan stamp, index entry or
    /// envelope is dropped, a resident call with no stamp is stamped now, one with no key
    /// list is indexed again under the keys no other call holds, and a key a
    /// resident call owns is never moved.
    pub fn reconcile(&self, now_ms: i64) -> Reconciled {
        let mut inner = self.locked();
        let Inner { calls, takeover, .. } = &mut *inner;
        let orphan_takeover = takeover.retain(|call_ref| {
            reads::one();
            calls.contains_key(call_ref)
        });
        let calls = inner.calls.len();
        let mut fixed = if inner.touched.len() == calls && inner.indexed.len() == calls {
            Reconciled::default()
        } else {
            reconcile_inner(&mut inner, now_ms)
        };
        fixed.orphan_takeover = orphan_takeover;
        fixed
    }

    /// The state an insert a panic cut before its stamp leaves: `call_ref`'s
    /// stamp gone.
    #[cfg(test)]
    pub(crate) fn cut_stamp(&self, call_ref: &str) {
        self.locked().touched.remove(call_ref);
    }

    /// The state a removal a panic cut after its first write leaves:
    /// `call_ref` gone from the call map alone.
    #[cfg(test)]
    pub(crate) fn cut_call(&self, call_ref: &str) {
        self.locked().calls.remove(call_ref);
    }

    /// Whether a routing-index entry names `call_ref`.
    #[cfg(test)]
    pub(crate) fn indexes(&self, call_ref: &str) -> bool {
        let inner = self.locked();
        inner.indexed.contains_key(call_ref) || inner.sip_index.values().any(|r| r == call_ref)
    }
}

fn reconcile_inner(inner: &mut Inner, now_ms: i64) -> Reconciled {
    let mut fixed = Reconciled::default();
    let Inner { calls, touched, indexed, sip_index, topologies, .. } = inner;
    fixed.orphan_envelopes += topologies.drop_orphans(|call_ref| {
        reads::one();
        calls.contains_key(call_ref)
    });
    touched.retain(|call_ref, _| {
        reads::one();
        let resident = calls.contains_key(call_ref);
        fixed.orphan_stamps += u64::from(!resident);
        resident
    });
    indexed.retain(|call_ref, _| {
        reads::one();
        let resident = calls.contains_key(call_ref);
        fixed.orphan_index += u64::from(!resident);
        resident
    });
    sip_index.retain(|_, owner| {
        reads::one();
        let resident = calls.contains_key(owner);
        fixed.orphan_index += u64::from(!resident);
        resident
    });
    for (call_ref, call) in calls.iter() {
        reads::one();
        if !touched.contains_key(call_ref) {
            touched.insert(call_ref.clone(), now_ms);
            fixed.missing_stamps += 1;
        }
        if !indexed.contains_key(call_ref) {
            let keys = call_index_keys(call);
            for key in &keys {
                sip_index.entry(key.clone()).or_insert_with(|| call_ref.clone());
            }
            indexed.insert(call_ref.clone(), keys);
            fixed.missing_index += 1;
        }
    }
    fixed
}

/// The entries the passes of this thread read: counted in a test alone.
mod reads {
    #[cfg(test)]
    thread_local! {
        static READ: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// One entry of a table is read.
    pub(super) fn one() {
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
