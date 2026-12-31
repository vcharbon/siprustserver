//! Which write a [`ReplicatingCallStore`] takes, under its metadata lock: the
//! resurrection tombstones and the call incarnation a `(p,b)` version orders.

use std::collections::HashMap;
use std::sync::Arc;

use super::super::incarnation::is_another_call;
use super::super::resurrection::{Burial, ResurrectionTombstones};
use super::{CallMeta, ReplicatingCallStore};
use crate::store::{
    locked, PartitionRole, PropagateDirection, DISPLACED_BODIES, RESURRECTION_TOMBSTONES,
};

/// What a write is, for the rules of [`ReplicatingCallStore::admits`].
#[derive(Clone, Copy)]
pub(super) struct Write {
    pub(super) role: PartitionRole,
    pub(super) direction: Option<PropagateDirection>,
    pub(super) now: i64,
}

impl ReplicatingCallStore {
    /// The incarnation rule of a write of `incarnation` of `call_ref`, under
    /// the metadata lock (ADR-0014, "`(p,b)` orders one call incarnation").
    /// `false` leaves the store as it is:
    ///
    /// - a buried call stays buried (the resurrection guard); a write of a call
    ///   another one replaced re-stamps its burial, and a backup keeps it for
    ///   the replica reap;
    /// - an acting backup's write (`Reverse`) never replaces another call: the
    ///   authority replaced the call it serves, so the call is buried as
    ///   replaced and its body kept for the reap.
    ///
    /// `true` stores the write. When it replaces another call, that call's
    /// record, body and index keys go first and the call is buried as
    /// replaced; a backup keeps its body for the reap when the body is a
    /// version it wrote as acting backup (`b > 0`) with no write of the
    /// primary applied over it since
    /// ([`written_here`](ReplicatingCallStore::written_here)): only such a
    /// version can be a terminal it deferred, and the primary settles its own,
    /// those it wrote after a reclaim included.
    pub(super) fn admits(
        &self,
        meta: &mut HashMap<String, CallMeta>,
        call_ref: &str,
        incarnation: Option<&str>,
        body: &Arc<[u8]>,
        write: Write,
    ) -> bool {
        let mut tombstones = locked(&self.tombstones, RESURRECTION_TOMBSTONES);
        match tombstones.burial(call_ref, incarnation, write.now) {
            Some(Burial::Deleted) => return false,
            Some(Burial::Replaced) => {
                // A copy still writing the replaced call keeps it buried for as
                // long as it writes, not just the window after the replacement.
                if let Some(id) = incarnation {
                    tombstones.bury(call_ref, Some(id.to_string()), Burial::Replaced, write.now);
                }
                if write.role == PartitionRole::Backup {
                    self.keep_for_reap(incarnation, body);
                }
                return false;
            }
            None => {}
        }
        let held = meta.get(call_ref).and_then(|m| m.meta.incarnation.clone());
        if !is_another_call(held.as_deref(), incarnation) {
            return true;
        }
        if write.direction == Some(PropagateDirection::Reverse) {
            let owned = incarnation.map(str::to_string);
            tombstones.bury(call_ref, owned, Burial::Replaced, write.now);
            if write.role == PartitionRole::Backup {
                self.keep_for_reap(incarnation, body);
            }
            return false;
        }
        self.displace(meta, &mut tombstones, call_ref, write.now);
        true
    }

    /// The call held on `call_ref` gives way to another one, as
    /// [`admits`](Self::admits) states.
    pub(super) fn displace(
        &self,
        meta: &mut HashMap<String, CallMeta>,
        tombstones: &mut ResurrectionTombstones,
        call_ref: &str,
        now: i64,
    ) {
        let Some(gone) = meta.remove(call_ref) else { return };
        self.account_role(Some(gone.role), None);
        let removed =
            self.inner.remove_body(gone.role, &gone.primary, call_ref, &gone.meta.indexes);
        tombstones.bury(call_ref, gone.meta.incarnation.clone(), Burial::Replaced, now);
        let written_here_as_backup = gone.meta.call_bgen > 0 && gone.meta.skew_offset_ms.is_none();
        if let (PartitionRole::Backup, true, Some(removed)) =
            (gone.role, written_here_as_backup, removed)
        {
            self.keep_for_reap(gone.meta.incarnation.as_deref(), &removed);
        }
    }

    fn keep_for_reap(&self, incarnation: Option<&str>, body: &Arc<[u8]>) {
        if let Some(id) = incarnation {
            locked(&self.displaced, DISPLACED_BODIES).insert(id.to_string(), body.clone());
        }
    }
}
