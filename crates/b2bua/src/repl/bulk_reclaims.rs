//! The bulk reclaims a restarted node owes before it reads ready (ADR-0055
//! §8): a `ReclaimAll` the pullers ask of the router counts as it is sent,
//! and a park pass that ends counts the requests the router took before it
//! started. The node latches Ready only while every reclaim asked has its park
//! pass ended, so the proxy routes nothing to it while its partition is being
//! parked and its reclaim writes are on their way to the backup's takeover
//! copies.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// Clone-cheap counts of the bulk reclaims asked and parked; a node that
/// never asks one owes none.
#[derive(Clone, Default)]
pub struct BulkReclaims {
    inner: Arc<Counts>,
}

#[derive(Default)]
struct Counts {
    asked: AtomicU64,
    parked: AtomicU64,
}

impl BulkReclaims {
    /// A `ReclaimAll` is about to be sent to the router.
    pub(crate) fn ask(&self) {
        self.inner.asked.fetch_add(1, Ordering::SeqCst);
    }

    /// A park pass ended that covers the first `taken` `ReclaimAll`s the
    /// router took.
    pub(crate) fn parked(&self, taken: u64) {
        self.inner.parked.fetch_max(taken, Ordering::SeqCst);
    }

    /// Whether every `ReclaimAll` asked so far has its park pass ended.
    pub(crate) fn all_parked(&self) -> bool {
        let asked = self.inner.asked.load(Ordering::SeqCst);
        self.inner.parked.load(Ordering::SeqCst) >= asked
    }
}
