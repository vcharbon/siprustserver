use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;

use async_trait::async_trait;
use sip_clock::testkit::advance_settled;

use super::*;
use crate::anchor::relay::RelayBounds;
use crate::anchor::{Answer, Probe, SessionReport, Unreachable};

/// A relay port whose openings answer a grant after `delay`, or never while
/// `hung`, logging every opening asked and every command sent.
#[derive(Default)]
struct Slow {
    delay: Duration,
    hung: AtomicBool,
    asked: AtomicUsize,
    granted: Mutex<Vec<String>>,
    sent: Mutex<Vec<AnchorCommand>>,
}

#[async_trait]
impl AnchorPort for Slow {
    fn pair(&self) -> &str {
        "pair-a"
    }

    async fn open(&self, open: &Open) -> Result<AnchorGrant, AnchorRefused> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        if self.hung.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        tokio::time::sleep(self.delay).await;
        self.granted.lock().unwrap().push(open.session.clone());
        let at = |port| SocketAddr::from(([203, 0, 113, 1], port));
        Ok(AnchorGrant { caller: at(30000), callee: at(30002) })
    }

    async fn send(&self, command: &AnchorCommand) -> Result<Answer, Unreachable> {
        self.sent.lock().unwrap().push(command.clone());
        Ok(Answer::Released(SessionReport::default()))
    }

    async fn list(&self) -> Result<BTreeSet<String>, Unreachable> {
        Ok(BTreeSet::new())
    }

    async fn probe(&self) -> Result<Probe, Unreachable> {
        Ok(Probe::default())
    }
}

/// What the opening of a call works on: its port, the worker's queue, its
/// drainer started, and the breaker.
struct Rig {
    slow: Arc<Slow>,
    port: Arc<dyn AnchorPort>,
    queue: Arc<CommandQueue>,
    breaker: OpenBreaker,
    bounds: RelayBounds,
}

impl Rig {
    fn new(slow: Slow, bounds: RelayBounds) -> Self {
        let slow = Arc::new(slow);
        let port: Arc<dyn AnchorPort> = slow.clone();
        let queue = CommandQueue::new(port.clone(), &bounds);
        tokio::spawn(queue.clone().run());
        let breaker = OpenBreaker::new(bounds.breaker_misses, bounds.breaker_open);
        Self { slow, port, queue, breaker, bounds }
    }

    /// The opening of `name` within `budget`, and how long it waited.
    async fn open(
        &self,
        name: &str,
        budget: SetupBudget,
    ) -> (Result<AnchorGrant, AnchorRefused>, Duration) {
        let start = Instant::now();
        let open = Open::new(name, "pair-a");
        let answer =
            super::open(&self.port, &self.queue, &self.breaker, self.bounds.open, open, budget)
                .await;
        (answer, start.elapsed())
    }

    fn sent(&self) -> Vec<AnchorCommand> {
        self.slow.sent.lock().unwrap().clone()
    }
}

/// A budget of `length` from now.
fn budget(length: Duration) -> SetupBudget {
    SetupBudget::from_receipt(Instant::now(), length)
}

fn refused(why: &str) -> Result<AnchorGrant, AnchorRefused> {
    Err(AnchorRefused(why.to_string()))
}

async fn settle() {
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test(start_paused = true)]
async fn an_opening_answered_late_is_refused_at_its_bound_and_its_late_grant_released() {
    let late = Duration::from_millis(500);
    let rig = Rig::new(Slow { delay: late, ..Slow::default() }, RelayBounds::default());
    let (answer, waited) = rig.open("a", budget(Duration::from_secs(5))).await;
    assert_eq!(answer, refused(UNANSWERED));
    assert_eq!(waited, rig.bounds.open, "refused at its own bound");
    settle().await;
    assert!(rig.sent().is_empty(), "nothing to release before the grant lands");

    advance_settled(late - rig.bounds.open).await;
    settle().await;
    assert_eq!(*rig.slow.granted.lock().unwrap(), ["a"], "the relay granted it late");
    assert_eq!(rig.sent(), [AnchorCommand::Release(Release::new("a"))], "and it is released");
}

#[tokio::test(start_paused = true)]
async fn an_opening_whose_late_answer_never_lands_is_dropped_after_the_retry_bound() {
    let rig = Rig::new(
        Slow { hung: AtomicBool::new(true), ..Slow::default() },
        RelayBounds { queue_cap: 1, ..RelayBounds::default() },
    );
    let (answer, _) = rig.open("a", budget(Duration::from_secs(5))).await;
    assert_eq!(answer, refused(UNANSWERED));
    assert!(!rig.queue.admits_open(), "the opening awaited fills the queue of one");
    let (answer, _) = rig.open("b", budget(Duration::from_secs(5))).await;
    assert_eq!(answer, refused(QUEUE_FULL));
    assert_eq!(rig.slow.asked.load(Ordering::SeqCst), 1, "the relay is not asked");

    advance_settled(rig.bounds.retry).await;
    settle().await;
    assert!(rig.queue.admits_open(), "no longer awaited");
    assert!(rig.sent().is_empty(), "no grant landed, nothing to release");
}

#[tokio::test(start_paused = true)]
async fn the_setup_budget_cuts_an_opening_before_its_bound_and_no_miss_is_counted() {
    let rig =
        Rig::new(Slow { hung: AtomicBool::new(true), ..Slow::default() }, RelayBounds::default());
    let left = rig.bounds.open / 2;
    for name in ["a", "b", "c", "d"] {
        let (answer, waited) = rig.open(name, budget(left)).await;
        assert_eq!(answer, refused(BUDGET_SPENT));
        assert_eq!(waited, left, "the budget's end, not the opening's bound");
    }
    assert_eq!(rig.slow.asked.load(Ordering::SeqCst), 4, "the breaker stays closed");
}

#[tokio::test(start_paused = true)]
async fn the_breaker_opens_after_a_run_of_misses_and_closes_again() {
    let rig =
        Rig::new(Slow { hung: AtomicBool::new(true), ..Slow::default() }, RelayBounds::default());
    let five = || budget(Duration::from_secs(5));
    for name in ["a", "b", "c"] {
        let (answer, waited) = rig.open(name, five()).await;
        assert_eq!((answer, waited), (refused(UNANSWERED), rig.bounds.open));
    }
    let (answer, waited) = rig.open("d", five()).await;
    assert_eq!((answer, waited), (refused(BREAKER_OPEN), Duration::ZERO), "refused at once");
    assert_eq!(rig.slow.asked.load(Ordering::SeqCst), 3, "the relay is not asked");

    rig.slow.hung.store(false, Ordering::SeqCst);
    advance_settled(rig.bounds.breaker_open).await;
    for name in ["e", "f"] {
        let (answer, _) = rig.open(name, five()).await;
        assert!(answer.is_ok(), "{name}: the trial is answered and the breaker closed");
    }
    assert_eq!(rig.slow.asked.load(Ordering::SeqCst), 5);
}
