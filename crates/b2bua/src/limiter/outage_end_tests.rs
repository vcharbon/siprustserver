//! The end of an outage no breaker saw, calls having ended all along it: the
//! requests that empty the release queue, counted at the limiter, grow with the
//! failed ones, never with the calls.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::time::Instant;

use super::lease::LimiterLease;
use super::release_queue::{ReleaseQueue, ReleaseQueueConfig};
use super::{
    AdmitOutcome, CallLimiter, LimiterEntry, LimiterHeld, LimiterReports, RefreshAnswer,
    RefreshCall, ReleaseAnswer,
};
use crate::metrics::B2buaMetrics;

const LEASE: Duration = Duration::from_secs(300);
/// What the client waits for an answer.
const BUDGET: Duration = Duration::from_secs(2);
/// How long an answered request takes.
const ROUND_TRIP: Duration = Duration::from_millis(5);

#[derive(Default)]
struct Limiter {
    down: AtomicBool,
    failed: AtomicUsize,
    answered: AtomicUsize,
}

#[async_trait]
impl CallLimiter for Limiter {
    fn admit_budget(&self) -> Duration {
        super::LOCAL_ADMIT_BUDGET
    }
    async fn admit(
        &self,
        _: &str,
        _: u64,
        _: &LimiterHeld,
        _: &[LimiterEntry],
        _: bool,
    ) -> AdmitOutcome {
        AdmitOutcome::NotSent
    }
    async fn release(&self, _: &[String]) -> ReleaseAnswer {
        if self.down.load(Ordering::SeqCst) {
            tokio::time::sleep(BUDGET).await;
            self.failed.fetch_add(1, Ordering::SeqCst);
            return ReleaseAnswer::Unavailable;
        }
        tokio::time::sleep(ROUND_TRIP).await;
        self.answered.fetch_add(1, Ordering::SeqCst);
        ReleaseAnswer::Released
    }
    async fn refresh(&self, _: &[RefreshCall]) -> RefreshAnswer {
        RefreshAnswer::Unavailable
    }
    fn report_to(&self, _: LimiterReports) {}
}

/// A queue at the end of an outage of `outage`, a call having ended every
/// `every` of it.
async fn after(outage: Duration, every: Duration) -> (Arc<ReleaseQueue>, Arc<Limiter>) {
    let limiter = Arc::new(Limiter::default());
    limiter.down.store(true, Ordering::SeqCst);
    let config = ReleaseQueueConfig { lease: LimiterLease::starting_at(LEASE), cap: 100_000 };
    let queue = ReleaseQueue::new(limiter.clone(), config, B2buaMetrics::new());
    tokio::spawn(queue.clone().run());
    let end = Instant::now() + outage;
    let mut call = 0;
    while Instant::now() < end {
        queue.push(&format!("call-{call}"));
        call += 1;
        tokio::time::sleep(every).await;
    }
    limiter.down.store(false, Ordering::SeqCst);
    (queue, limiter)
}

/// The requests that empty the queue: one for each that failed, one for each full
/// one, and the few an eighth's growth takes.
fn few(calls: usize, limiter: &Limiter) -> usize {
    limiter.failed.load(Ordering::SeqCst) + calls / 1_000 + 8
}

#[tokio::test(start_paused = true)]
async fn the_queue_empties_in_requests_as_few_as_failed() {
    for (outage, every) in [(10, 1_000), (60, 100), (240, 1_000), (240, 10)] {
        let (outage, every) = (Duration::from_secs(outage), Duration::from_millis(every));
        let (queue, limiter) = after(outage, every).await;
        let calls = queue.waiting();
        tokio::time::sleep(Duration::from_secs(8)).await;
        assert_eq!(queue.waiting(), 0, "{outage:?}: {calls} calls");
        let sent = limiter.answered.load(Ordering::SeqCst);
        assert!(sent <= few(calls, &limiter), "{outage:?}: {calls} calls in {sent} requests");
    }
}

/// A planned exit right behind the outage gives no call up.
#[tokio::test(start_paused = true)]
async fn a_flush_empties_it_within_its_bound() {
    let (queue, _) = after(Duration::from_secs(240), Duration::from_millis(10)).await;
    let flush = queue.flush(Duration::from_secs(1)).await;
    assert_eq!(flush.given_up, 0, "{flush:?}");
}
