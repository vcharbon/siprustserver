//! This node's own stored record of a call, read in one step and written over
//! in one step: a write of the call's backup, its ending included, that lands
//! between the two is never written over.

use std::sync::Arc;

use call::Call;

use super::{
    envelope, partition_of, role_of, CallState, Enveloped, LockHeld, Measured, PartitionRole,
    StoreError,
};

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
        let (body, skew) = repl.body_and_skew(role, &primary, call_ref, false)?;
        Some((envelope::decode(&self.codec, &body).ok()?, skew))
    }

    /// [`write`](Self::write) `call`, the record of a resident call, carrying
    /// the body `measured` built, unless this node is the call's primary and
    /// its backup wrote the stored record past the live copy's backup counter:
    /// that write is the record, and the live copy is to meet it at the
    /// counters it stands at ([`StoreError::BackupWroteSince`]). `Ok` says
    /// whether the write was logged.
    pub(crate) fn write_unless_backup_wrote(
        &self,
        _held: &impl LockHeld,
        call: impl Into<Arc<Call>>,
        measured: Option<Measured>,
    ) -> Result<bool, StoreError> {
        let call = call.into();
        let call_ref = &call.call_ref;
        let Some(changed) = self.changes_state(&call) else { return Ok(false) };
        if self.backup_of(call_ref).is_none() {
            self.update_counted(call, changed);
            return Ok(false);
        }
        let mut topology = self.topology(call_ref);
        let owns = role_of(&self.self_ordinal, call_ref) == PartitionRole::Primary;
        let read_bak_gen = topology.as_ref().filter(|_| owns).map(|t| t.bak_gen);
        if let Some(t) = &mut topology {
            self.count_write(t, call_ref, changed);
        }
        let body = measured.and_then(Measured::into_body);
        self.flush_at(&call, self.replicated_ttl_ms, body, topology, read_bak_gen)?;
        self.update_counted(call, changed);
        Ok(true)
    }
}

#[cfg(test)]
mod tests;
