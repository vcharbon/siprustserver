//! A resume from another thread while a request that failed is put back.

use std::sync::atomic::{AtomicBool, Ordering};

use super::*;
use crate::limiter::testkit::held_of;
use crate::limiter::NoopLimiter;

const LEASE: Duration = Duration::from_secs(3_600);
const ROUNDS: usize = 20_000;

/// A resume makes every call due as if never sent, so it must find each one
/// either in flight or waiting: a call it finds in neither waits its whole lease.
#[test]
fn a_resume_at_any_instant_of_a_failure_leaves_every_call_to_be_sent() {
    let lease = LimiterLease::starting_at(LEASE);
    let config = RefreshBatchConfig { tick: Duration::ZERO, max: 100, lease, cap: 100 };
    let batch = RefreshBatch::new(Arc::new(NoopLimiter), config, B2buaMetrics::new(), |_| {});
    let over = AtomicBool::new(false);
    std::thread::scope(|threads| {
        threads.spawn(|| {
            while !over.load(Ordering::Relaxed) {
                batch.resume();
            }
        });
        let lost = (0..ROUNDS).find(|round| {
            for key in ["a", "b"] {
                batch.mark(key, "call", &held_of(&["x".to_string()]));
            }
            while batch.take().is_none() {
                std::thread::yield_now();
            }
            match round % 2 {
                0 => batch.unanswered(),
                _ => batch.refused(),
            }
            batch.lock().sends.next() == Next::Never
        });
        over.store(true, Ordering::Relaxed);
        assert_eq!(lost, None, "the round whose calls wait and are never sent");
    });
}
