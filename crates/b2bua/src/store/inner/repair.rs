//! The repair of one call whose write a panic cut: its derived entries follow
//! the call map again. It reads that call's entries and no other call's.

use call::{call_index_keys, Call};

use super::super::reconcile::{reads, Reconciled};
use super::{Inner, Statement, Tables};

impl Inner {
    /// Repair the call of one cut write, at `now_ms`, adding what it corrected
    /// to `fixed`; `false` when none is left. The last cut comes first: a key it
    /// took goes back to a call an earlier one may have taken it from. A repair
    /// is tried once, whatever becomes of it.
    pub(in crate::store) fn repair_one(&mut self, now_ms: i64, fixed: &mut Reconciled) -> bool {
        self.set_aside();
        let Some(cut) = self.cut.pop() else { return false };
        reads::one();
        match self.tables.calls.get(&cut.call_ref).cloned() {
            Some(call) => self.complete(&call, &cut.left, now_ms, fixed),
            None => self.clear(&cut, fixed),
        }
        for owner in &cut.displaced {
            self.tables.give_back(owner);
        }
        true
    }

    /// The resident `call` has the keys, the stamp and the listing it is owed.
    /// A key another call holds stays with it.
    fn complete(&mut self, call: &Call, left: &[String], now_ms: i64, fixed: &mut Reconciled) {
        let call_ref = call.call_ref.as_str();
        let tables = &mut self.tables;
        let keys = call_index_keys(call);
        let listed = tables.indexed.remove(call_ref).unwrap_or_default();
        let stale = left.iter().chain(&listed).filter(|key| !keys.contains(key));
        fixed.orphan_index += tables.drop_keys(call_ref, stale);
        let vacant = keys.iter().any(|key| !tables.sip_index.contains_key(key));
        fixed.missing_index += u64::from(vacant || listed != keys);
        tables.indexed.insert(call_ref.to_string(), keys);
        tables.give_back(call_ref);
        fixed.missing_stamps += u64::from(!tables.touched.contains_key(call_ref));
        tables.touched.entry(call_ref.to_string()).or_insert(now_ms);
        tables.topologies.relist(call_ref);
    }

    /// Nothing names the call of `cut`, gone from the call map.
    fn clear(&mut self, cut: &Statement, fixed: &mut Reconciled) {
        let call_ref = cut.call_ref.as_str();
        let tables = &mut self.tables;
        let listed = tables.indexed.remove(call_ref);
        fixed.orphan_index += u64::from(listed.is_some());
        let keys = cut.left.iter().chain(listed.iter().flatten());
        fixed.orphan_index += tables.drop_keys(call_ref, keys);
        fixed.orphan_stamps += u64::from(tables.touched.remove(call_ref).is_some());
        fixed.orphan_envelopes += u64::from(tables.topologies.get(call_ref).is_some());
        tables.topologies.write(call_ref, None);
        tables.topologies.relist(call_ref);
        fixed.orphan_takeover += u64::from(self.takeover.remove(call_ref));
        self.parked.remove(call_ref);
        self.discharging.remove(call_ref);
        self.retire_lock(call_ref);
    }
}

impl Tables {
    /// Drop each of `keys` that `call_ref` holds: how many.
    fn drop_keys<'a>(&mut self, call_ref: &str, keys: impl Iterator<Item = &'a String>) -> u64 {
        let mut dropped = 0;
        for key in keys {
            reads::one();
            if self.sip_index.get(key).is_some_and(|owner| owner == call_ref) {
                self.sip_index.remove(key);
                dropped += 1;
            }
        }
        dropped
    }

    /// Point the listed keys of `call_ref` no call holds at it, if resident.
    fn give_back(&mut self, call_ref: &str) {
        let Self { calls, indexed, sip_index, .. } = self;
        let listed = indexed.get(call_ref).filter(|_| calls.contains_key(call_ref));
        for key in listed.into_iter().flatten() {
            reads::one();
            sip_index.entry(key.clone()).or_insert_with(|| call_ref.to_string());
        }
    }
}
