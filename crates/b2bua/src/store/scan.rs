//! The reads of one partition of the replicating store as they are stored: its
//! call bodies decoded, its `callRef`s alone, one Element's body undecoded.

use std::sync::Arc;

use super::envelope::{self, Enveloped};
use super::{partition_of, CallState, CallStore, PartitionRole};

impl CallState {
    /// Decode every call body `(role, primary)` holds in the replicating store
    /// — this node's own `pri:{self}` for the bulk reclaim (ADR-0011 X11).
    /// The router materialises what it serves through the per-call read. Empty
    /// when no replicating store is wired. Each entry pairs the decoded call with
    /// its persisted clock-skew offset (`0` when the record carries none) — the
    /// router moves the call's instants into this node's frame by it before
    /// reading them (ADR-0055 §9). `beat` runs once
    /// per body read, so a caller's loop pulse shows a long scan making
    /// progress.
    pub async fn scan_partition(
        &self,
        role: PartitionRole,
        primary: &str,
        beat: &(dyn Fn() + Sync),
    ) -> Vec<(Enveloped, i64)> {
        let Some(repl) = self.repl_store() else {
            return Vec::new();
        };
        let bodies = repl.scan_calls(role, primary).await.unwrap_or_default();
        bodies
            .iter()
            .filter_map(|b| {
                beat();
                envelope::decode(&self.codec, b).ok()
            })
            .map(|c| {
                let skew = repl.skew_offset_ms(&c.call.call_ref).unwrap_or(0);
                (c, skew)
            })
            .collect()
    }

    /// The `callRef` of every call body `(role, primary)` holds, nothing decoded
    /// — a departed peer's `bak:{peer}` for the departure sweep (ADR-0047),
    /// which reads each body in turn. Empty when no replicating store is wired.
    pub fn partition_refs(&self, role: PartitionRole, primary: &str) -> Vec<String> {
        self.repl_store().map(|repl| repl.scan_call_refs(role, primary)).unwrap_or_default()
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
