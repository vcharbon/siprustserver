//! Which calls have a backup (ADR-0055 §3, ADR-0037 item 4): the replicas
//! this node refused as a backup at its ceiling, and this node's own calls
//! that have no backup for life.

use std::collections::HashSet;

use repl_net::frame::Partition;

use super::super::incarnation::is_another_call;
use super::ReplicatingCallStore;
use crate::store::{
    locked, PartitionRole, REPLICA_METADATA, REPLICA_REFUSALS, RESURRECTION_TOMBSTONES,
};

impl ReplicatingCallStore {
    /// Refuse the replica of call `incarnation` on `call_ref` of `primary` at
    /// this backup's ceiling (ADR-0037 item 4), or for a write of it that could
    /// not be applied: its writes are refused until the refusal lapses, once the
    /// writes in flight have arrived.
    pub fn refuse_replica(&self, call_ref: &str, primary: &str, incarnation: Option<&str>) {
        let now = self.clock.now_ms();
        locked(&self.refusals, REPLICA_REFUSALS).replicas.refuse(
            call_ref,
            incarnation,
            primary,
            now,
        );
    }

    /// Drop the replica of call `incarnation` on `call_ref` this node holds as a
    /// backup for `primary`, with its entry toward `primary`, as if it had
    /// never been stored: it leaves no tombstone, so a new scan of `primary`
    /// may offer the call again. Another call on the ref stays.
    pub fn drop_replica(&self, call_ref: &str, primary: &str, incarnation: Option<&str>) {
        {
            let mut meta = locked(&self.meta, REPLICA_METADATA);
            let Some(held) = meta.get(call_ref) else { return };
            if held.role != PartitionRole::Backup
                || is_another_call(held.meta.incarnation.as_deref(), incarnation)
            {
                return;
            }
            let Some(gone) = meta.remove(call_ref) else { return };
            self.account_role(Some(gone.role), None);
            self.inner.remove_body(gone.role, &gone.primary, call_ref, &gone.meta.indexes);
        }
        self.changelog.forget(primary, Partition::Pri, call_ref);
    }

    /// A write of call `incarnation` on `call_ref` of `primary` could not be
    /// applied: drop the replica this backup holds on the ref. An earlier call's
    /// goes as if the write had replaced it, its delete being in that write (one
    /// changelog entry a ref).
    pub fn drop_written_past(&self, call_ref: &str, primary: &str, incarnation: Option<&str>) {
        {
            let mut meta = locked(&self.meta, REPLICA_METADATA);
            let Some(held) = meta.get(call_ref) else { return };
            if held.role == PartitionRole::Backup
                && is_another_call(held.meta.incarnation.as_deref(), incarnation)
            {
                let mut tombstones = locked(&self.tombstones, RESURRECTION_TOMBSTONES);
                self.displace(&mut meta, &mut tombstones, call_ref, self.clock.now_ms());
                drop(tombstones);
                drop(meta);
                return self.changelog.forget(primary, Partition::Pri, call_ref);
            }
        }
        self.drop_replica(call_ref, primary, incarnation);
    }

    /// Whether this backup refused the replica of call `incarnation` on
    /// `call_ref`.
    pub fn refused_replica(&self, call_ref: &str, incarnation: Option<&str>) -> bool {
        locked(&self.refusals, REPLICA_REFUSALS).replicas.refuses(call_ref, incarnation)
    }

    /// Drop every refusal of `primary`'s replicas: a new scan of it states
    /// every call it backs up here.
    pub fn clear_refusals_of(&self, primary: &str) {
        locked(&self.refusals, REPLICA_REFUSALS).replicas.clear_primary(primary);
    }

    /// Standing replica refusals, all primaries.
    #[cfg(test)]
    pub fn refused_count(&self) -> usize {
        locked(&self.refusals, REPLICA_REFUSALS).replicas.len()
    }

    /// Admit the new call `call_ref` with no backup, for its whole life.
    pub fn leave_unbacked(&self, call_ref: &str) {
        locked(&self.refusals, REPLICA_REFUSALS).unbacked.insert(call_ref);
    }

    /// Admit the new call `call_ref` with its backup: an earlier call on the
    /// ref that had none does not stand for it.
    pub fn admit_backed(&self, call_ref: &str) {
        locked(&self.refusals, REPLICA_REFUSALS).unbacked.remove(call_ref);
    }

    /// `backup` refused the replica of this node's call `incarnation` on
    /// `call_ref`: the call has no backup from here on, its entry toward
    /// `backup` goes, and no scan of this node offers it to `backup` again. A
    /// call this node does not hold with `backup` as its backup (gone, or
    /// another call on the ref) is left alone.
    pub fn backup_refused(&self, backup: &str, call_ref: &str, incarnation: Option<&str>) {
        {
            let mut meta = locked(&self.meta, REPLICA_METADATA);
            let Some(m) = meta.get_mut(call_ref) else { return };
            if m.role != PartitionRole::Primary || m.backup.as_deref() != Some(backup) {
                return;
            }
            if incarnation.is_some_and(|i| m.meta.incarnation.as_deref() != Some(i)) {
                return;
            }
            m.backup = None;
            locked(&self.refusals, REPLICA_REFUSALS).unbacked.insert(call_ref);
        }
        self.changelog.forget(backup, Partition::Bak, call_ref);
    }

    /// Whether this node's call `call_ref` has no backup.
    pub fn unbacked(&self, call_ref: &str) -> bool {
        locked(&self.refusals, REPLICA_REFUSALS).unbacked.contains(call_ref)
    }

    /// The callRefs of this node's calls with no backup, read under one lock.
    pub fn unbacked_refs(&self) -> HashSet<String> {
        locked(&self.refusals, REPLICA_REFUSALS).unbacked.refs()
    }

    /// This node's live calls with no backup.
    pub fn unbacked_count(&self) -> usize {
        locked(&self.refusals, REPLICA_REFUSALS).unbacked.len()
    }

    /// Give up `backup` for this node's call `call_ref`: a write of it could
    /// not reach the backup (its body does not encode, or its frame is refused
    /// unsent), so the call has no backup from here on (ADR-0055 §3). The
    /// call's entry toward `backup` becomes a delete, so a replica the backup
    /// holds of an earlier write goes, and no scan offers the call again. The
    /// delete names no call: the entry it takes the place of may hold the delete
    /// of an earlier call on the ref. A call this node does not hold as primary is
    /// left unbacked all the same.
    pub fn abandon_backup(&self, backup: &str, call_ref: &str) {
        {
            let mut meta = locked(&self.meta, REPLICA_METADATA);
            locked(&self.refusals, REPLICA_REFUSALS).unbacked.insert(call_ref);
            if let Some(m) = meta.get_mut(call_ref) {
                if m.role == PartitionRole::Primary {
                    m.backup = None;
                }
            }
        }
        let stated = crate::repl::changelog::DeleteStated::default();
        self.changelog.bump_delete(backup, call_ref, Partition::Bak, stated, None);
    }
}
