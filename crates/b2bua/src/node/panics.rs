//! What panicked under a worker and was contained, read through a probe that
//! outlives its [`B2buaCore`]: with what its [`B2buaMetrics`] count, the input
//! of the end-of-run check that nothing of it panicked.
//!
//! [`B2buaMetrics`]: crate::metrics::B2buaMetrics

#[cfg(feature = "media")]
use std::sync::atomic::Ordering;
use std::sync::Arc;

use super::B2buaCore;

/// Reads how many panics a worker contained, its core dropped or not.
pub type PanicsProbe = Arc<dyn Fn() -> u64 + Send + Sync>;

impl B2buaCore {
    /// The turns of this worker's transaction layer that panicked, the
    /// datagrams the parser panicked on, and the tasks serving its media relay
    /// that panicked. The probe holds counters alone.
    pub fn panics_probe(&self) -> PanicsProbe {
        let txn = self.txn_metrics().clone();
        #[cfg(feature = "media")]
        let relay = self.ctx.anchor.as_ref().map(crate::anchor::WorkerRelay::restarts);
        Arc::new(move || {
            let of_the_txn = txn.turn_panics() + txn.parse_panics();
            #[cfg(feature = "media")]
            let of_the_relay = relay.as_ref().map_or(0, |count| count.load(Ordering::Relaxed));
            #[cfg(not(feature = "media"))]
            let of_the_relay = 0;
            of_the_txn + of_the_relay
        })
    }
}
