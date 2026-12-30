//! **Acting-backup dialog resolution**: the call a message names, read from
//! the replicating store's SIP index (the puller's `put_call` writes
//! `idx:<key>` → callRef) in the [`IndexLookup::probes`] order the live index
//! uses.

use call::{IndexHit, IndexLookup, Probe};

use super::{role_of, CallState, CallStore, PartitionRole, StoreError};

impl CallState {
    /// Whether this node replicates: it holds other primaries' replicas.
    pub fn replicates(&self) -> bool {
        self.repl_store().is_some()
    }

    /// The call of an in-dialog request or a CANCEL of the authenticated `peer`, if any,
    /// that states no `callRef` of ours, and the namespace that matched, counted as a takeover
    /// resolution when this node backs the call up; a call of its own, which
    /// a reboot reclaim has not made resident yet, is no takeover. A request
    /// routed per RFC 3261 §12.2.1.1 carries our
    /// Contact, `callRef` included, as its Request-URI, and a strict router's
    /// §16.4 rewrite restores it; only an element that rewrites the
    /// Request-URI leaves the call to be found by dialog identity. The router
    /// awaits this read when the live index
    /// ([`resolve_from_sip_key_sync`](Self::resolve_from_sip_key_sync)) misses,
    /// as it does on a backup that never served the call. `Ok(None)` with no
    /// replicating store or no replica; `Err` when a read failed, so the store
    /// cannot say whether the dialog exists.
    pub async fn resolve_from_replica_index(
        &self,
        lookup: IndexLookup<'_>,
        peer: Option<&str>,
    ) -> Result<Option<IndexHit>, StoreError> {
        let hit = self.replica_index_hit(lookup, peer).await?;
        if let Some(hit) = &hit {
            if role_of(&self.self_ordinal, &hit.call_ref) == PartitionRole::Backup {
                self.note_takeover_resolved(hit);
            }
        }
        Ok(hit)
    }

    /// Count a call the replica index resolved for a takeover.
    pub fn note_takeover_resolved(&self, hit: &IndexHit) {
        self.metrics.bump_repl_takeover_resolved();
        self.note_takeover(&hit.call_ref, "resolved");
    }

    /// The call `lookup` names in the replicating store's SIP index, read
    /// as [`resolve_from_replica_index`](Self::resolve_from_replica_index)
    /// reads it, counting nothing: among the legs with `peer`.
    pub async fn replica_index_hit(
        &self,
        lookup: IndexLookup<'_>,
        peer: Option<&str>,
    ) -> Result<Option<IndexHit>, StoreError> {
        let Some(repl) = self.repl_store() else { return Ok(None) };
        let mut key = lookup.key_buffer(peer);
        let mut hit = None;
        for probe in lookup.probes() {
            match *probe {
                Probe::Resolve(kind) => {
                    lookup.write_key(kind, peer, &mut key);
                    hit = repl.get_index(&key).await?.map(|call_ref| IndexHit { call_ref, kind });
                    if hit.is_some() {
                        break;
                    }
                }
                Probe::Refuse(kind) => {
                    lookup.write_key(kind, peer, &mut key);
                    if repl.get_index(&key).await?.is_some() {
                        break;
                    }
                }
            }
        }
        Ok(hit)
    }
}
