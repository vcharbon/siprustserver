//! The replica store's reap: the expired bodies it evicts, handed to the
//! router as they were stored.

use std::sync::Arc;

use super::CallState;

impl CallState {
    /// Physically evict every expired replica body, changelog tombstone and
    /// stale resurrection tombstone (the missed-delete ghost backstop,
    /// ADR-0014), and return the evicted bodies for the router to settle
    /// (`router::reclaim::reap`). A read never evicts, so each expired body is
    /// returned by exactly one pass. Empty without a replicating store.
    pub async fn reap_replica(&self, now_ms: i64) -> ReapedBodies {
        let Some(repl) = self.repl_store() else {
            return ReapedBodies::default();
        };
        ReapedBodies { expired: repl.reap(now_ms).await, displaced: repl.take_displaced() }
    }
}

/// The bodies one replica reap evicted ([`CallState::reap_replica`]), as they
/// were stored: none is decoded.
#[derive(Default)]
pub struct ReapedBodies {
    /// Bodies whose TTL ran out.
    pub expired: Vec<Arc<[u8]>>,
    /// Bodies another call on their ref replaced on this backup
    /// ([`take_displaced`](crate::repl::ReplicatingCallStore::take_displaced)).
    pub displaced: Vec<Arc<[u8]>>,
}
