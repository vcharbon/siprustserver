//! The worker a SUT runs now: its one core, or under a replay that restarts
//! the worker ([`crate::pair`]) the last one started.

use std::sync::{Arc, Mutex, RwLock};

use b2bua::limiter::LimiterWorker;
use b2bua::B2buaCore;
use sip_txn::TransactionMetrics;

use crate::failure_view::LiveCalls;

/// The live core, shared with what restarts it. A core replaced here is
/// dropped, as a dead process's memory goes, but for what its transaction layer
/// counted.
#[derive(Clone)]
pub(crate) struct LiveCore(
    Arc<RwLock<Arc<B2buaCore>>>,
    LiveLimiter,
    Arc<Mutex<Vec<TransactionMetrics>>>,
);

/// The live core's handle on its call limiter, which keeps no worker alive.
#[derive(Clone)]
pub struct LiveLimiter(Arc<RwLock<LimiterWorker>>);

impl LiveLimiter {
    pub fn now(&self) -> LimiterWorker {
        self.0.read().expect("the live limiter").clone()
    }
}

impl LiveCore {
    pub(crate) fn new(core: B2buaCore) -> Self {
        let limiter = LiveLimiter(Arc::new(RwLock::new(core.limiter().clone())));
        Self(Arc::new(RwLock::new(Arc::new(core))), limiter, Arc::default())
    }

    pub(crate) fn now(&self) -> Arc<B2buaCore> {
        self.0.read().expect("the live core").clone()
    }

    /// How many calls the live worker holds, read as [`calls_probe`](Self::calls_probe) reads.
    pub(crate) fn active_calls_probe(&self) -> Arc<dyn Fn() -> usize + Send + Sync> {
        let live = Arc::downgrade(&self.0);
        Arc::new(move || {
            live.upgrade().map_or(0, |live| live.read().expect("the live core").active_calls())
        })
    }

    pub(crate) fn limiter(&self) -> LiveLimiter {
        self.1.clone()
    }

    /// The live calls, read through a probe that keeps no worker alive.
    pub(crate) fn calls_probe(&self) -> LiveCalls {
        let live = Arc::downgrade(&self.0);
        Arc::new(move || {
            let core = live.upgrade()?.read().expect("the live core").clone();
            core.live_calls_probe()()
        })
    }

    /// The turns of the transaction layer that panicked, on every core so far.
    pub(crate) fn txn_turn_panics(&self) -> u64 {
        let replaced = self.2.lock().expect("the cores replaced");
        let before: u64 = replaced.iter().map(TransactionMetrics::turn_panics).sum();
        before + self.now().txn_metrics().turn_panics()
    }

    pub(crate) fn replace(&self, next: B2buaCore) {
        let gone = self.now().txn_metrics().clone();
        self.2.lock().expect("the cores replaced").push(gone);
        *self.1 .0.write().expect("the live limiter") = next.limiter().clone();
        *self.0.write().expect("the live core") = Arc::new(next);
    }
}
