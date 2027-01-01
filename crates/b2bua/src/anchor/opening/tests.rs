use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;

use async_trait::async_trait;
use sip_clock::testkit::advance_settled;

use super::*;
use crate::anchor::relay::RelayBounds;
use crate::anchor::RelayCounts;
use crate::anchor::{Answer, Probe, SessionReport, Unreachable};
use crate::limiter::release_queue::ReleaseFlush;

/// What the relay says of an opening it refuses.
const NO_PORT: &str = "no free port";

/// A relay port whose openings answer a grant after `delay`, a refusal
/// while `refuses`, or never while `hung`, and whose commands are never
/// answered while `sends_hung`, logging every opening asked and every
/// command sent.
#[derive(Default)]
struct Slow {
    delay: Duration,
    refuses: AtomicBool,
    hung: AtomicBool,
    sends_hung: AtomicBool,
    asked: AtomicUsize,
    granted: Mutex<Vec<String>>,
    sent: Mutex<Vec<AnchorCommand>>,
    /// Woken to have the relay answer the commands it left hanging.
    answered: tokio::sync::Notify,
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
        if self.refuses.load(Ordering::SeqCst) {
            return Err(AnchorRefused(NO_PORT.to_string()));
        }
        self.granted.lock().unwrap().push(open.session.clone());
        let at = |port| SocketAddr::from(([203, 0, 113, 1], port));
        Ok(AnchorGrant::plain(at(30000), at(30002)))
    }

    async fn send(&self, command: &AnchorCommand) -> Result<Answer, Unreachable> {
        self.sent.lock().unwrap().push(command.clone());
        if self.sends_hung.load(Ordering::SeqCst) {
            self.answered.notified().await;
        }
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
        let rig = Self::idle(slow, bounds);
        tokio::spawn(rig.queue.clone().run());
        rig
    }

    /// The rig, its queue's dispatcher not started.
    fn idle(slow: Slow, bounds: RelayBounds) -> Self {
        let slow = Arc::new(slow);
        let port: Arc<dyn AnchorPort> = slow.clone();
        let queue = CommandQueue::new(port.clone(), &bounds, Box::new(|_| {}));
        let breaker = OpenBreaker::new(bounds.breaker_misses, bounds.breaker_open);
        Self { slow, port, queue, breaker, bounds }
    }

    /// The opening of `name` within `budget`, and how long it waited.
    async fn open(
        &self,
        name: &str,
        budget: SetupBudget,
    ) -> (Result<AnchorGrant, OpenRefused>, Duration) {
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

/// Refused for `why` before the relay was asked: the call owes nothing.
fn unasked(why: &str) -> Result<AnchorGrant, OpenRefused> {
    Err(OpenRefused::unasked(why))
}

/// Refused for `why` once the relay was asked: the call owes its session.
fn asked(why: &str) -> Result<AnchorGrant, OpenRefused> {
    Err(OpenRefused::asked(AnchorRefused(why.to_string())))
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
    assert_eq!(answer, asked(UNANSWERED));
    assert_eq!(waited, rig.bounds.open, "refused at its own bound");
    settle().await;
    assert!(rig.sent().is_empty(), "nothing to release before the grant lands");

    advance_settled(late - rig.bounds.open).await;
    settle().await;
    assert_eq!(*rig.slow.granted.lock().unwrap(), ["a"], "the relay granted it late");
    assert_eq!(rig.sent(), [AnchorCommand::Release(Release::new("a"))], "and it is released");
    let counts = rig.queue.counts();
    let released =
        RelayCounts { refused_unanswered: 1, releases_unreported: 1, ..Default::default() };
    assert_eq!(counts, released, "its late grant released, the test relay reporting nothing");
}

/// The relay may have made the session before it refused the rest: where the
/// call's release was handed over, it is released once more.
#[tokio::test(start_paused = true)]
async fn an_opening_refused_late_is_released_again_once_the_call_s_release_was_handed_over() {
    let release = || AnchorCommand::Release(Release::new("a"));
    for is_released in [true, false] {
        let refuses = AtomicBool::new(true);
        let late = Duration::from_millis(500);
        let rig =
            Rig::new(Slow { delay: late, refuses, ..Slow::default() }, RelayBounds::default());
        let (answer, _) = rig.open("a", budget(Duration::from_secs(5))).await;
        assert_eq!(answer, asked(UNANSWERED));
        if is_released {
            rig.queue.push(release());
        }
        advance_settled(late).await;
        settle().await;
        let sent = if is_released { vec![release(), release()] } else { Vec::new() };
        assert_eq!(rig.sent(), sent, "the call's release handed over: {is_released}");
    }
}

/// A release in flight may have been applied before the grant: the grant's is
/// sent once that one is settled.
#[tokio::test(start_paused = true)]
async fn a_grant_that_lands_while_the_call_s_release_is_in_flight_is_released_after_it() {
    let late = Duration::from_millis(500);
    let slow = Slow { delay: late, sends_hung: true.into(), ..Slow::default() };
    let rig = Rig::new(slow, RelayBounds::default());
    let (answer, _) = rig.open("a", budget(Duration::from_secs(5))).await;
    assert_eq!(answer, asked(UNANSWERED));
    rig.queue.push(AnchorCommand::Release(Release::new("a")));
    advance_settled(late).await;
    settle().await;
    assert_eq!(*rig.slow.granted.lock().unwrap(), ["a"]);
    assert_eq!(rig.sent().len(), 1, "one at a time");
    rig.slow.sends_hung.store(false, Ordering::SeqCst);
    rig.slow.answered.notify_waiters();
    settle().await;
    let release = || AnchorCommand::Release(Release::new("a"));
    assert_eq!(rig.sent(), [release(), release()]);
}

/// An opening the relay refuses is answered: counted under its own reason,
/// once, and no miss of the breaker's.
#[tokio::test(start_paused = true)]
async fn an_opening_the_relay_refuses_is_counted_by_its_reason_and_is_no_miss() {
    let refusing = Slow { refuses: AtomicBool::new(true), ..Slow::default() };
    let rig = Rig::new(refusing, RelayBounds::default());
    for name in ["a", "b", "c", "d"] {
        let (answer, _) = rig.open(name, budget(Duration::from_secs(5))).await;
        assert_eq!(answer, asked(NO_PORT));
    }
    assert_eq!(rig.slow.asked.load(Ordering::SeqCst), 4, "the breaker stays closed");
    let counts = rig.queue.counts();
    assert_eq!(counts, RelayCounts { refused_by_relay: 4, ..RelayCounts::default() });
}

#[tokio::test(start_paused = true)]
async fn an_opening_whose_late_answer_never_lands_is_dropped_after_the_retry_bound() {
    let rig = Rig::new(
        Slow { hung: AtomicBool::new(true), ..Slow::default() },
        RelayBounds { queue_cap: 1, ..RelayBounds::default() },
    );
    let (answer, _) = rig.open("a", budget(Duration::from_secs(5))).await;
    assert_eq!(answer, asked(UNANSWERED));
    let (answer, _) = rig.open("b", budget(Duration::from_secs(5))).await;
    assert_eq!(answer, unasked(QUEUE_FULL), "the opening awaited fills the queue of one");
    assert_eq!(rig.slow.asked.load(Ordering::SeqCst), 1, "the relay is not asked");

    advance_settled(rig.bounds.retry).await;
    settle().await;
    assert_eq!(rig.queue.admit(), Ok(()), "no longer awaited");
    assert!(rig.sent().is_empty(), "no grant landed, nothing to release");
}

/// The relay may apply it still: given up, it is logged once by its session's
/// name, which is released once more where its call released it, and no more.
#[tokio::test(start_paused = true)]
async fn an_opening_given_up_is_logged_once_and_its_call_s_release_sent_once_more() {
    let release = || AnchorCommand::Release(Release::new("a"));
    for is_released in [true, false] {
        let (_guard, log) = observe_testkit::test_buffer();
        let rig = Rig::new(Slow { hung: true.into(), ..Slow::default() }, RelayBounds::default());
        let (answer, _) = rig.open("a", budget(Duration::from_secs(5))).await;
        assert_eq!(answer, asked(UNANSWERED));
        if is_released {
            rig.queue.push(release());
        }
        advance_settled(rig.bounds.retry).await;
        settle().await;
        let sent = if is_released { vec![release(), release()] } else { Vec::new() };
        assert_eq!(rig.sent(), sent, "the call's release handed over: {is_released}");
        let given_up = log.matching("an opening or a renewal given up");
        let [line] = given_up.as_slice() else { panic!("logged once: {given_up:?}") };
        assert!(line.contains("session=a"), "{}", line.line());
        advance_settled(rig.bounds.retry).await;
        assert_eq!(rig.sent(), sent, "no more");
    }
}

/// The queue's admission comes before the relay is asked: an opening
/// refused for a queue behind costs no wait and is counted apart.
#[tokio::test(start_paused = true)]
async fn an_opening_behind_a_queue_past_its_admission_bound_is_refused_at_once() {
    let rig =
        Rig::idle(Slow::default(), RelayBounds { admit_pending: 1, ..RelayBounds::default() });
    for name in ["x", "y"] {
        rig.queue.push(AnchorCommand::Release(Release::new(name)));
    }
    let (answer, waited) = rig.open("a", budget(Duration::from_secs(5))).await;
    assert_eq!((answer, waited), (unasked(QUEUE_BEHIND), Duration::ZERO));
    assert_eq!(rig.slow.asked.load(Ordering::SeqCst), 0, "the relay is not asked");
    let counts = rig.queue.counts();
    assert_eq!((counts.refused_behind, counts.refused_full), (1, 0));
}

/// A relay that stops answering: a command handed over waits behind the one
/// in flight, and once it waited past the admission wait every opening is
/// refused from the queue's state, before the breaker counted any miss.
#[tokio::test(start_paused = true)]
async fn a_relay_that_stops_answering_is_met_by_the_admission_before_the_breaker() {
    let slow = Slow { hung: true.into(), sends_hung: true.into(), ..Slow::default() };
    let rig = Rig::new(slow, RelayBounds { in_flight: 1, ..RelayBounds::default() });
    for name in ["x", "y"] {
        rig.queue.push(AnchorCommand::Release(Release::new(name)));
    }
    settle().await;
    assert_eq!(rig.sent(), [AnchorCommand::Release(Release::new("x"))], "y waits");
    advance_settled(rig.bounds.admit_wait + Duration::from_millis(1)).await;
    for name in ["a", "b", "c", "d"] {
        let (answer, waited) = rig.open(name, budget(Duration::from_secs(5))).await;
        assert_eq!((answer, waited), (unasked(QUEUE_BEHIND), Duration::ZERO));
    }
    assert_eq!(rig.slow.asked.load(Ordering::SeqCst), 0, "no opening tried, no miss");
    assert!(!rig.breaker.is_open(Instant::now()));
}

/// A drained worker's flush waits for an opening missed and still awaited:
/// its late grant's release is sent before the flush returns.
#[tokio::test(start_paused = true)]
async fn a_flush_waits_for_an_opening_awaited_and_sends_its_late_grant_s_release() {
    let late = Duration::from_millis(500);
    let rig = Rig::new(Slow { delay: late, ..Slow::default() }, RelayBounds::default());
    let (answer, _) = rig.open("a", budget(Duration::from_secs(5))).await;
    assert_eq!(answer, asked(UNANSWERED));
    assert_eq!(rig.queue.unsent(), 1, "the opening awaited");
    let flush = rig.queue.flush(Duration::from_secs(1)).await;
    let waited = late - rig.bounds.open;
    assert_eq!(flush, ReleaseFlush { queued: 1, given_up: 0, elapsed: waited });
    assert_eq!(rig.sent(), [AnchorCommand::Release(Release::new("a"))]);
}

/// An opening still awaited at the flush's bound is given up, counted as a
/// release given up once, and no longer awaited.
#[tokio::test(start_paused = true)]
async fn an_opening_still_awaited_at_the_flush_bound_is_given_up_and_counted_once() {
    let rig =
        Rig::new(Slow { hung: AtomicBool::new(true), ..Slow::default() }, RelayBounds::default());
    let (answer, _) = rig.open("a", budget(Duration::from_secs(5))).await;
    assert_eq!(answer, asked(UNANSWERED));
    let within = Duration::from_millis(500);
    let flush = rig.queue.flush(within).await;
    assert_eq!(flush, ReleaseFlush { queued: 1, given_up: 1, elapsed: within });
    settle().await;
    assert_eq!(rig.queue.unsent(), 0, "abandoned");
    assert_eq!(rig.queue.flush(within).await.given_up, 0, "given up once");
    assert_eq!(rig.queue.counts().releases_given_up, 1);
}

#[tokio::test(start_paused = true)]
async fn the_setup_budget_cuts_an_opening_before_its_bound_and_no_miss_is_counted() {
    let rig =
        Rig::new(Slow { hung: AtomicBool::new(true), ..Slow::default() }, RelayBounds::default());
    let left = rig.bounds.open / 2;
    for name in ["a", "b", "c", "d"] {
        let (answer, waited) = rig.open(name, budget(left)).await;
        assert_eq!(answer, asked(BUDGET_SPENT));
        assert_eq!(waited, left, "the budget's end, not the opening's bound");
    }
    assert_eq!(rig.slow.asked.load(Ordering::SeqCst), 4, "the breaker stays closed");
    let counts = rig.queue.counts();
    assert_eq!(counts, RelayCounts { refused_budget_spent: 4, ..RelayCounts::default() });
}

#[tokio::test(start_paused = true)]
async fn the_breaker_opens_after_a_run_of_misses_and_closes_again() {
    let rig =
        Rig::new(Slow { hung: AtomicBool::new(true), ..Slow::default() }, RelayBounds::default());
    let five = || budget(Duration::from_secs(5));
    for name in ["a", "b", "c"] {
        let (answer, waited) = rig.open(name, five()).await;
        assert_eq!((answer, waited), (asked(UNANSWERED), rig.bounds.open));
    }
    let (answer, waited) = rig.open("d", five()).await;
    assert_eq!((answer, waited), (unasked(BREAKER_OPEN), Duration::ZERO), "refused at once");
    assert_eq!(rig.slow.asked.load(Ordering::SeqCst), 3, "the relay is not asked");
    let counts = rig.queue.counts();
    let refused = (counts.refused_unanswered, counts.refused_breaker_open);
    assert_eq!(refused, (3, 1), "each refusal under its reason");

    rig.slow.hung.store(false, Ordering::SeqCst);
    advance_settled(rig.bounds.breaker_open).await;
    for name in ["e", "f"] {
        let (answer, _) = rig.open(name, five()).await;
        assert!(answer.is_ok(), "{name}: the trial is answered and the breaker closed");
    }
    assert_eq!(rig.slow.asked.load(Ordering::SeqCst), 5);
}
