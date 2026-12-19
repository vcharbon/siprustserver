//! What a worker still holds of the calls it served, read through a probe
//! that outlives a borrow of its [`B2buaCore`]: the input of the end-of-run
//! check that a call over leaves nothing behind on any node.

use std::sync::{Arc, Weak};
use std::time::Duration;

use super::B2buaCore;

/// Every trace of a call a worker can hold. All zero or empty once each call
/// it saw is over and each copy it held is evicted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Holdings {
    /// Each per-call index of the call state still holding an entry, with
    /// its size ([`B2buaCore::state_residue`]): live calls, locks, takeover
    /// and parked marks among them.
    pub residue: Vec<(&'static str, usize)>,
    /// New calls admitted at ingress and not born yet.
    pub unborn: u64,
    /// Call timers armed in the timer driver.
    pub timers: u64,
    /// SIP transactions, client and server, in any state.
    pub transactions: usize,
    /// Replica bodies in either partition, an expired one until the replica
    /// reap evicts it.
    pub replicas: u64,
}

impl Holdings {
    /// Whether the worker holds nothing of any call.
    pub fn is_empty(&self) -> bool {
        self == &Self::default()
    }

    /// Whether the worker holds a call, live or parked, or a new call not
    /// born yet.
    pub fn holds_a_call(&self) -> bool {
        self.unborn > 0 || self.residue.iter().any(|(index, n)| *index == "calls" && *n > 0)
    }
}

/// Reads a worker's [`Holdings`]; `None` once the worker's state is gone.
pub type HoldingsProbe = Arc<dyn Fn() -> Option<Holdings> + Send + Sync>;

impl B2buaCore {
    /// This worker's [`Holdings`], read through a probe that keeps none of
    /// its state alive. Read-only.
    pub fn holdings_probe(&self) -> HoldingsProbe {
        let ctx = Arc::downgrade(&self.ctx);
        let store = self.repl_store.as_ref().map(Arc::downgrade);
        Arc::new(move || {
            let ctx = ctx.upgrade()?;
            let replicas = store.as_ref().and_then(Weak::upgrade).map_or(0, |s| s.meta_counts().0);
            Some(Holdings {
                residue: ctx.state.residue(),
                unborn: ctx.unborn.count(),
                timers: ctx.metrics.timer_live(),
                transactions: ctx.txn.metrics().active_transactions(),
                replicas,
            })
        })
    }

    /// The longest a replica body this worker holds for a peer of its own
    /// reboot budget stays after the body's last write: the budget its TTL
    /// carries, then one pass of the replica reap that evicts it.
    pub fn copy_lifetime(&self) -> Duration {
        let budget = u64::try_from(self.ctx.replica.reboot_budget_sec).unwrap_or(0);
        let reap = u64::try_from(self.ctx.config.reaper_sweep_interval_sec.max(1)).unwrap_or(1);
        Duration::from_secs(budget + reap)
    }
}
