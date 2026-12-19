//! The count of a player's sends that did not leave, shared with whoever
//! watches it.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// The datagrams a player did not send: refused by its endpoint, or not
/// written. Every clone reads the same count, after the player is gone too.
#[derive(Debug, Clone, Default)]
pub struct SendErrors(Arc<AtomicU64>);

impl SendErrors {
    pub fn count(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }

    pub(crate) fn add(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}
