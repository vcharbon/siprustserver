//! A call's write to the replicating store, at the version it states: the
//! vector its writer counted, and, for a write made from a version read before,
//! the backup counter of that version.

use call::{call_index_keys, Call};

use super::{flush_body, role_of, CallState, CallTopology, PartitionRole, StoreError};

impl CallState {
    /// Count this node's write of `call_ref` on `t`, its vector, and stamp it
    /// when the write `changed` a compared field ([`update`](Self::update)).
    pub(super) fn count_write(&self, t: &mut CallTopology, call_ref: &str, changed: bool) {
        match role_of(&self.self_ordinal, call_ref) {
            PartitionRole::Primary => t.gen += 1,
            PartitionRole::Backup => t.bak_gen += 1,
        }
        if changed {
            t.stamp_vector();
        }
    }

    /// Encode `call` in the envelope `topology`, around `inner` when the
    /// caller holds the codec's body of it, and write it under `ttl_ms`. Made
    /// from a version read at `read_bak_gen`, the write is refused when the
    /// call's backup wrote past it; a body that does not encode is no refusal:
    /// the call is left with no backup. A write of a call with a backup peer
    /// counts as propagated.
    pub(super) fn flush_at(
        &self,
        call: &Call,
        ttl_ms: i64,
        inner: Option<Vec<u8>>,
        topology: Option<CallTopology>,
        read_bak_gen: Option<i64>,
    ) -> Result<(), StoreError> {
        let Some(repl) = self.repl.as_ref() else { return Ok(()) };
        let call_ref = &call.call_ref;
        let (call_gen, call_bgen) = topology.as_ref().map_or((0, 0), CallTopology::vector);
        let (role, primary, mut opts) = self.store_target(call_ref);
        let body = flush_body::encode(&self.codec, &self.metrics, call, &topology, inner);
        let Some(body) = body else {
            self.abandon_backup(&opts, call_ref);
            return Ok(());
        };
        opts.incarnation = Some(call.incarnation().to_string());
        opts.answered = call::helpers::caller_answered(call);
        opts.read_bak_gen = read_bak_gen;
        let keys = call_index_keys(call);
        repl.write_put(role, &primary, call_ref, body, &keys, ttl_ms, call_gen, call_bgen, &opts)?;
        if self.backup_of(call_ref).is_some() {
            self.metrics.bump_repl_flush_propagated();
        }
        Ok(())
    }
}
