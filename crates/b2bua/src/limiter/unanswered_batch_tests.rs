//! The release queue and the refresh batch over a limiter that gives one key no
//! answer, or gives none to any for a while: every other call passes within a
//! number of sends, counted at the limiter.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;

use super::lease::LimiterLease;
use super::refresh_batch::{RefreshBatch, RefreshBatchConfig};
use super::release_queue::{ReleaseQueue, ReleaseQueueConfig};
use super::testkit::{held_of, replies};
use super::{
    AdmitOutcome, CallLimiter, LimiterEntry, LimiterHeld, LimiterReports, RefreshAnswer,
    RefreshCall, RefreshOutcome, ReleaseAnswer,
};
use crate::metrics::B2buaMetrics;

const LEASE: Duration = Duration::from_secs(120);
const TICK: Duration = Duration::from_secs(1);
/// What the client waits for an answer.
const BUDGET: Duration = Duration::from_secs(2);
/// The call the limiter gives no answer to, whatever else a request names.
const UNANSWERED: &str = "unanswered-call";
/// More calls than three requests carry.
const OTHERS: usize = 3_000;

/// What a request naming [`UNANSWERED`] meets.
#[derive(Clone, Copy, Debug)]
enum Fault {
    /// Nothing until the client's budget.
    Silence,
    /// Its connection closed.
    Close,
    /// A panic of the sender.
    Panic,
}

/// A limiter that counts the sends and keeps the calls it answered.
struct Counting {
    fault: Fault,
    down: AtomicBool,
    sends: Mutex<usize>,
    answered: Mutex<HashSet<String>>,
}

impl Counting {
    /// Whether the request naming `keys` is answered.
    async fn answers(&self, keys: Vec<String>) -> bool {
        *self.sends.lock().unwrap() += 1;
        if self.down.load(Ordering::SeqCst) {
            tokio::time::sleep(BUDGET).await;
            return false;
        }
        if keys.iter().any(|key| key == UNANSWERED) {
            match self.fault {
                Fault::Silence => tokio::time::sleep(BUDGET).await,
                Fault::Close => {}
                Fault::Panic => panic!("the client panics on this call"),
            }
            return false;
        }
        self.answered.lock().unwrap().extend(keys);
        true
    }
}

#[async_trait]
impl CallLimiter for Counting {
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
    async fn release(&self, keys: &[String]) -> ReleaseAnswer {
        match self.answers(keys.to_vec()).await {
            true => ReleaseAnswer::Released,
            false => ReleaseAnswer::Unavailable,
        }
    }
    async fn refresh(&self, calls: &[RefreshCall]) -> RefreshAnswer {
        match self.answers(calls.iter().map(|call| call.key.clone()).collect()).await {
            true => RefreshAnswer::Answered(replies(calls, RefreshOutcome::Extended)),
            false => RefreshAnswer::Unavailable,
        }
    }
    fn report_to(&self, _: LimiterReports) {}
}

/// Which of the two senders a run drives.
#[derive(Clone, Copy, Debug)]
enum Sender {
    Releases,
    Refreshes,
}

const RUNS: [(Sender, Fault); 6] = [
    (Sender::Releases, Fault::Silence),
    (Sender::Releases, Fault::Close),
    (Sender::Releases, Fault::Panic),
    (Sender::Refreshes, Fault::Silence),
    (Sender::Refreshes, Fault::Close),
    (Sender::Refreshes, Fault::Panic),
];

struct Rig {
    sender: Sender,
    limiter: Arc<Counting>,
    releases: Arc<ReleaseQueue>,
    refreshes: Arc<RefreshBatch>,
}

fn rig(sender: Sender, fault: Fault) -> Rig {
    let limiter = Arc::new(Counting {
        fault,
        down: AtomicBool::new(false),
        sends: Mutex::new(0),
        answered: Mutex::default(),
    });
    let lease = LimiterLease::starting_at(LEASE);
    let config = ReleaseQueueConfig { lease: lease.clone(), cap: 10_000 };
    let releases = ReleaseQueue::new(limiter.clone(), config, B2buaMetrics::new());
    let config = RefreshBatchConfig { tick: TICK, max: 1_000, lease, cap: 10_000 };
    let refreshes = RefreshBatch::new(limiter.clone(), config, B2buaMetrics::new(), |_| {});
    tokio::spawn(releases.clone().run());
    tokio::spawn(refreshes.clone().run());
    Rig { sender, limiter, releases, refreshes }
}

impl Rig {
    fn queue(&self, key: &str) {
        match self.sender {
            Sender::Releases => self.releases.push(key),
            Sender::Refreshes => self.refreshes.mark(key, key, &held_of(&["x".into()])),
        }
    }

    fn queue_others(&self) {
        for nth in 0..OTHERS {
            self.queue(&format!("call-{nth}"));
        }
    }

    fn waiting(&self) -> usize {
        match self.sender {
            Sender::Releases => self.releases.waiting(),
            Sender::Refreshes => self.refreshes.due(),
        }
    }

    fn sends(&self) -> usize {
        *self.limiter.sends.lock().unwrap()
    }

    /// How many sends it takes from now until `calls` calls in all are
    /// answered, within a lease.
    async fn sends_until(&self, calls: usize) -> Option<usize> {
        let from = self.sends();
        let end = tokio::time::Instant::now() + LEASE / 2;
        while tokio::time::Instant::now() < end {
            if self.limiter.answered.lock().unwrap().len() >= calls {
                return Some(self.sends() - from);
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        None
    }
}

/// The call is the oldest waiting. What was not sent with it passes in the next
/// sends, what was within a few more, and a call queued later behind at most
/// one more send of it, on which it waits one budget.
#[tokio::test(start_paused = true)]
async fn a_call_the_limiter_gives_no_answer_holds_no_other() {
    for (sender, fault) in RUNS {
        let r = rig(sender, fault);
        r.queue(UNANSWERED);
        r.queue_others();
        let apart = r.sends_until(OTHERS - 1_000).await;
        assert!(apart.is_some_and(|n| n <= 8), "{sender:?} {fault:?}: apart: {apart:?} sends");
        let beside = r.sends_until(OTHERS).await;
        assert!(beside.is_some_and(|n| n <= 40), "{sender:?} {fault:?}: beside: {beside:?} sends");
        for later in 1..=20 {
            tokio::time::sleep(Duration::from_millis(700)).await;
            r.queue(&format!("later-{later}"));
            let sends = r.sends_until(OTHERS + later).await;
            assert!(sends.is_some_and(|n| n <= 2), "{sender:?} {fault:?}: later: {sends:?} sends");
        }
        assert_eq!(r.waiting(), 1, "{sender:?} {fault:?}: it waits for its lease");
    }
}

/// An outage gives up nothing, however many sends it takes, and its end is no
/// long run of small requests.
#[tokio::test(start_paused = true)]
async fn an_outage_gives_up_no_call_and_all_pass_within_a_few_sends_of_its_end() {
    for sender in [Sender::Releases, Sender::Refreshes] {
        let r = rig(sender, Fault::Silence);
        r.limiter.down.store(true, Ordering::SeqCst);
        r.queue_others();
        tokio::time::sleep(LEASE / 2).await;
        assert!(r.sends() > 5, "{sender:?}: it goes on asking");
        assert_eq!(r.waiting(), OTHERS, "{sender:?}: every call waits");
        r.limiter.down.store(false, Ordering::SeqCst);
        let sends = r.sends_until(OTHERS).await;
        assert!(sends.is_some_and(|n| n <= 48), "{sender:?}: {sends:?} sends");
        assert_eq!(r.waiting(), 0, "{sender:?}");
    }
}
