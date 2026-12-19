//! The reads of one partition of the replicating store as they are stored: its
//! `callRef`s alone, one Element's body undecoded.

use std::sync::Arc;

use super::{partition_of, CallState, PartitionRole};

impl CallState {
    /// The `callRef` of every live call body `(role, primary)` holds, nothing
    /// decoded: this node's own `pri:{self}` for the bulk reclaim (ADR-0011
    /// X11), a departed peer's `bak:{peer}` for the departure sweep (ADR-0047).
    /// Each reads the bodies in turn. Empty when no replicating store is wired.
    pub fn partition_refs(&self, role: PartitionRole, primary: &str) -> Vec<String> {
        self.repl_store().map(|repl| repl.scan_call_refs(role, primary)).unwrap_or_default()
    }

    /// The primary of every `role` partition holding a live call body, each
    /// once. Empty when no replicating store is wired.
    pub fn partition_primaries(&self, role: PartitionRole) -> Vec<String> {
        self.repl_store().map(|repl| repl.scan_primaries(role)).unwrap_or_default()
    }

    /// Whether this node authored the version it holds of the `bak:{primary}`
    /// Element of `call_ref` as its acting backup: the backup counter is past
    /// zero, so a takeover here served it (ADR-0055 §7), and no write of the
    /// primary was applied over it since. The primary's reclaim writes the
    /// call once (ADR-0047 D7), and once applied here the call is the
    /// primary's again. `false` for a ref this node is primary for, or holds
    /// no Element of.
    pub fn acted_as_backup(&self, call_ref: &str) -> bool {
        let (role, primary) = partition_of(&self.self_ordinal, call_ref);
        if role != PartitionRole::Backup {
            return false;
        }
        self.repl_store().is_some_and(|repl| {
            repl.current_cv(role, &primary, call_ref).is_some_and(|(_, b)| b > 0)
                && repl.written_here(call_ref)
        })
    }

    /// Whether the store buries `incarnation` of `call_ref`: a delete or a
    /// replacing call removed its Element inside the tombstone window, so the
    /// call's author ended it. `false` without a replicating store.
    pub fn buries(&self, call_ref: &str, incarnation: &str) -> bool {
        self.repl_store().is_some_and(|repl| repl.buries(call_ref, Some(incarnation)))
    }

    /// The incarnation of every call of `primary` a delete removed here within
    /// the last `within`, and before `before_ms` when given, each once
    /// ([`ReplicatingCallStore::deleted_within`](crate::repl::ReplicatingCallStore::deleted_within)).
    /// Empty without a replicating store.
    pub fn deleted_within(
        &self,
        primary: &str,
        within: std::time::Duration,
        before_ms: Option<i64>,
    ) -> Vec<String> {
        self.repl_store()
            .map(|repl| repl.deleted_within(primary, within, before_ms))
            .unwrap_or_default()
    }

    /// Whether a delete removed a call of `primary` here within the last
    /// `within`; `false` without a replicating store.
    pub fn buries_deleted_within(&self, primary: &str, within: std::time::Duration) -> bool {
        self.repl_store().is_some_and(|repl| repl.buries_deleted_within(primary, within))
    }

    /// The body of the `bak:{primary}` Element of `call_ref` as its primary
    /// wrote it, not decoded; `None` for a ref this node holds no Element of.
    pub async fn replica_body(&self, call_ref: &str) -> Option<Arc<[u8]>> {
        let (role, primary) = partition_of(&self.self_ordinal, call_ref);
        if role != PartitionRole::Backup {
            return None;
        }
        self.repl_store()?.peek_body_raw(role, &primary, call_ref).await
    }
}
