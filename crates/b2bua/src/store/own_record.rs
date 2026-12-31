//! This node's own stored record of a call, read in one step and written over
//! in one step: a write of the call's backup, its ending included, that lands
//! between the two is never written over.

use call::Call;

use super::{envelope, partition_of, CallState, Enveloped, PartitionRole};

impl CallState {
    /// The body stored in this node's own partition for `call_ref`, with its
    /// clock-skew offset (`0` when none), both of one write (ADR-0055 §9).
    /// `None` when it is absent, expired, does not decode, or is another
    /// node's call.
    pub(crate) fn own_record(&self, call_ref: &str) -> Option<(Enveloped, i64)> {
        let repl = self.repl_store()?;
        let (role, primary) = partition_of(&self.self_ordinal, call_ref);
        if role != PartitionRole::Primary {
            return None;
        }
        let (body, meta) = repl.entry(role, &primary, call_ref)?;
        let copy = envelope::decode(&self.codec, &body).ok()?;
        Some((copy, meta.skew_offset_ms.unwrap_or(0)))
    }

    /// Write the resident `call` once, as [`update`](Self::update) and
    /// [`flush`](Self::flush) do, unless the call's backup wrote the stored
    /// record past the live copy's backup counter: that write is the record,
    /// and the live copy is to meet it at the counters it stands at. Whether
    /// the call was written. The caller holds the call's lock.
    pub(crate) fn write_unless_backup_wrote(&self, call: Call) -> bool {
        let Some(resident) = self.resident(&call.call_ref) else { return false };
        let read = self.topology(&call.call_ref);
        let read_bak_gen = read.as_ref().map(|t| t.bak_gen);
        let counted = read.map(|mut t| {
            let changed = !call::helpers::same_state(&resident, &call);
            self.count_write(&mut t, &call.call_ref, changed);
            t
        });
        let ttl_ms = self.replicated_ttl_ms;
        if self.flush_at(&call, ttl_ms, None, counted, read_bak_gen).is_err() {
            return false;
        }
        self.update(call);
        true
    }
}

#[cfg(test)]
mod tests;
