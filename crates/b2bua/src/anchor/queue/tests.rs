use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use async_trait::async_trait;
use sip_clock::testkit::advance_settled;

use super::*;
use crate::anchor::{AnchorGrant, AnchorRefused, Direction, Open, Probe, SessionReport};

/// A relay port that logs every command sent and answers it, fails it or
/// never answers it, at the test's say.
#[derive(Default)]
struct Scripted {
    sent: Mutex<Vec<AnchorCommand>>,
    /// Sends left to fail before one is answered.
    failing: AtomicUsize,
    down: AtomicBool,
    /// The next send is never answered.
    hang_next: AtomicBool,
    /// The next send panics.
    panic_next: AtomicBool,
}

#[async_trait]
impl AnchorPort for Scripted {
    fn pair(&self) -> &str {
        "pair-a"
    }

    async fn open(&self, _: &Open) -> Result<AnchorGrant, AnchorRefused> {
        Err(AnchorRefused("no opening in these tests".to_string()))
    }

    async fn send(&self, command: &AnchorCommand) -> Result<Answer, Unreachable> {
        self.sent.lock().unwrap().push(command.clone());
        assert!(!self.panic_next.swap(false, Ordering::SeqCst), "the port panics on {command:?}");
        if self.hang_next.swap(false, Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        let failing = self.failing.load(Ordering::SeqCst);
        if failing > 0 {
            self.failing.store(failing - 1, Ordering::SeqCst);
            return Err(Unreachable("scripted".to_string()));
        }
        if self.down.load(Ordering::SeqCst) {
            return Err(Unreachable("scripted".to_string()));
        }
        Ok(match command {
            AnchorCommand::Release(_) => Answer::Released(SessionReport::default()),
            AnchorCommand::Far(_) | AnchorCommand::Unaddressed(_) => Answer::Taken,
        })
    }

    async fn list(&self) -> Result<BTreeSet<String>, Unreachable> {
        Ok(BTreeSet::new())
    }

    async fn probe(&self) -> Result<Probe, Unreachable> {
        Ok(Probe::default())
    }
}

impl Scripted {
    fn sent(&self) -> Vec<AnchorCommand> {
        self.sent.lock().unwrap().clone()
    }

    /// How many times `command` was sent.
    fn times(&self, command: &AnchorCommand) -> usize {
        self.sent.lock().unwrap().iter().filter(|sent| *sent == command).count()
    }
}

/// A queue on `port` under `bounds`, its drainer not started.
fn idle(port: &Arc<Scripted>, bounds: RelayBounds) -> Arc<CommandQueue> {
    CommandQueue::new(port.clone(), &bounds)
}

/// `queue`'s drainer, started.
fn start(queue: &Arc<CommandQueue>) {
    tokio::spawn(queue.clone().run());
}

async fn settle() {
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
}

/// Side `side` of `name` at port `port` of a party (RFC 5737).
fn far(name: &str, side: AnchorSideId, port: u16) -> AnchorCommand {
    let rtp = SocketAddr::from(([192, 0, 2, 10], port));
    AnchorCommand::Far(Far::new(name, side, rtp, None, Direction::SendRecv))
}

fn release(name: &str) -> AnchorCommand {
    AnchorCommand::Release(Release::new(name))
}

fn unaddressed(name: &str, side: AnchorSideId) -> AnchorCommand {
    AnchorCommand::Unaddressed(Unaddressed::new(name, side))
}

/// The queue is filled before its drainer runs: what it holds is what it
/// coalesced.
#[tokio::test(start_paused = true)]
async fn a_burst_of_far_addresses_for_one_side_leaves_the_latest_queued() {
    let port = Arc::new(Scripted::default());
    let queue = idle(&port, RelayBounds::default());
    for rtp in [49170, 49172, 49174] {
        queue.push(far("a", AnchorSideId::Caller, rtp));
    }
    queue.push(far("a", AnchorSideId::Callee, 5004));
    assert_eq!(queue.commands(), 2, "one far address per side");
    start(&queue);
    settle().await;
    let latest = [far("a", AnchorSideId::Caller, 49174), far("a", AnchorSideId::Callee, 5004)];
    assert_eq!(port.sent(), latest, "the latest of each side, the caller's first");
}

/// The queue is filled before its drainer runs.
#[tokio::test(start_paused = true)]
async fn a_release_drops_the_queued_commands_of_its_name_and_of_no_other() {
    let port = Arc::new(Scripted::default());
    let queue = idle(&port, RelayBounds::default());
    queue.push(far("a", AnchorSideId::Caller, 49170));
    queue.push(unaddressed("a", AnchorSideId::Callee));
    queue.push(far("b", AnchorSideId::Caller, 49180));
    queue.push(release("a"));
    queue.push(far("a", AnchorSideId::Callee, 5004));
    assert_eq!(queue.commands(), 2, "a's release, b's far address");
    start(&queue);
    settle().await;
    assert_eq!(port.sent(), [release("a"), far("b", AnchorSideId::Caller, 49180)]);
    assert_eq!(queue.commands(), 0);
}

/// The queue is filled before its drainer runs.
#[tokio::test(start_paused = true)]
async fn a_full_queue_refuses_an_opening_and_keeps_every_release() {
    let port = Arc::new(Scripted::default());
    let queue = idle(&port, RelayBounds { queue_cap: 2, ..RelayBounds::default() });
    queue.push(far("a", AnchorSideId::Caller, 49170));
    assert!(queue.admits_open(), "one name of two");
    queue.push(far("a", AnchorSideId::Callee, 5004));
    queue.push(far("b", AnchorSideId::Caller, 49180));
    assert!(!queue.admits_open(), "two names: full");
    for name in ["c", "d", "a"] {
        queue.push(release(name));
    }
    assert_eq!(queue.commands(), 4, "every release is kept, past the cap");
    assert!(!queue.admits_open());
    start(&queue);
    settle().await;
    let sent = [release("a"), far("b", AnchorSideId::Caller, 49180), release("c"), release("d")];
    assert_eq!(port.sent(), sent);
    assert!(queue.admits_open(), "an empty queue admits an opening again");
    assert_eq!(queue.given_up(), GivenUp::default());
}

#[tokio::test(start_paused = true)]
async fn a_release_whose_send_fails_is_retried_then_given_up_and_counted() {
    let port = Arc::new(Scripted { down: AtomicBool::new(true), ..Scripted::default() });
    let retry = Duration::from_secs(2);
    let queue = idle(&port, RelayBounds { retry, ..RelayBounds::default() });
    start(&queue);
    queue.push(release("a"));
    settle().await;
    assert_eq!(port.sent(), [release("a")]);
    advance_settled(retry - Duration::from_millis(1)).await;
    settle().await;
    assert!(port.sent().len() > 2, "retried: {:?}", port.sent());
    assert_eq!(queue.commands(), 1, "still queued within the retry bound");
    assert_eq!(queue.given_up(), GivenUp::default());

    advance_settled(BACKOFF_MAX).await;
    settle().await;
    assert_eq!(queue.commands(), 0, "given up at the first failed send past the bound");
    assert_eq!(queue.given_up(), GivenUp { releases: 1, statements: 0 });
    let sends = port.sent().len();
    assert_eq!(queue.retried(), sends as u64, "every failed send counted");
    advance_settled(BACKOFF_MAX * 2).await;
    settle().await;
    assert_eq!(port.sent().len(), sends, "nothing more is sent");
}

/// The call ends while its far addresses have been failing for most of the
/// retry bound: its release is retried for a retry bound of its own.
#[tokio::test(start_paused = true)]
async fn a_release_handed_over_after_failing_far_addresses_has_a_retry_bound_of_its_own() {
    let port = Arc::new(Scripted { down: AtomicBool::new(true), ..Scripted::default() });
    let retry = Duration::from_secs(2);
    let queue = idle(&port, RelayBounds { retry, ..RelayBounds::default() });
    start(&queue);
    queue.push(far("a", AnchorSideId::Caller, 49170));
    settle().await;
    advance_settled(Duration::from_millis(1_500)).await;
    queue.push(release("a"));
    advance_settled(Duration::from_millis(2_000)).await;
    assert!(port.sent().contains(&release("a")), "the release was sent: {:?}", port.sent());
    assert_eq!(queue.commands(), 1, "and is retried past the far address's bound");
    assert_eq!(queue.given_up(), GivenUp::default(), "the far address was dropped, not given up");

    advance_settled(Duration::from_secs(4)).await;
    assert_eq!(queue.commands(), 0);
    assert_eq!(queue.given_up(), GivenUp { releases: 1, statements: 0 });
}

#[tokio::test(start_paused = true)]
async fn a_release_answered_after_failed_sends_is_sent_once_more_and_not_given_up() {
    let port = Arc::new(Scripted { failing: AtomicUsize::new(2), ..Scripted::default() });
    let queue = idle(&port, RelayBounds::default());
    start(&queue);
    queue.push(release("a"));
    queue.push(far("b", AnchorSideId::Caller, 49180));
    settle().await;
    advance_settled(BACKOFF_INITIAL).await;
    settle().await;
    assert_eq!(port.sent(), [release("a"), release("a")], "the second send waits its backoff");
    advance_settled(BACKOFF_INITIAL * 2).await;
    settle().await;
    assert_eq!(
        port.sent(),
        [release("a"), release("a"), release("a"), far("b", AnchorSideId::Caller, 49180)]
    );
    assert_eq!(queue.given_up(), GivenUp::default());
    assert_eq!(queue.commands(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_send_never_answered_fails_at_its_bound_and_the_command_is_sent_again() {
    let port = Arc::new(Scripted { hang_next: AtomicBool::new(true), ..Scripted::default() });
    let bounds = RelayBounds::default();
    let queue = idle(&port, bounds);
    start(&queue);
    queue.push(release("a"));
    queue.push(far("b", AnchorSideId::Caller, 49180));
    settle().await;
    advance_settled(bounds.send - Duration::from_millis(1)).await;
    settle().await;
    assert_eq!(port.sent(), [release("a")], "the hung send holds the queue up to its bound");
    advance_settled(Duration::from_millis(1) + BACKOFF_INITIAL).await;
    settle().await;
    assert_eq!(port.sent(), [release("a"), release("a"), far("b", AnchorSideId::Caller, 49180)]);
    assert_eq!(queue.retried(), 1);
}

/// A far address handed over while the side's earlier one is failing is the
/// one sent next: the failed one is not put back over it.
#[tokio::test(start_paused = true)]
async fn a_newer_far_address_takes_the_place_of_the_one_whose_send_failed() {
    let port = Arc::new(Scripted { hang_next: AtomicBool::new(true), ..Scripted::default() });
    let bounds = RelayBounds::default();
    let queue = idle(&port, bounds);
    start(&queue);
    queue.push(far("a", AnchorSideId::Caller, 49170));
    settle().await;
    queue.push(far("a", AnchorSideId::Caller, 49172));
    advance_settled(bounds.send + BACKOFF_INITIAL).await;
    settle().await;
    let sent = [far("a", AnchorSideId::Caller, 49170), far("a", AnchorSideId::Caller, 49172)];
    assert_eq!(port.sent(), sent);
    assert_eq!(queue.commands(), 0);
}

/// A later call's release is handed over once the panic is over.
#[tokio::test(start_paused = true)]
async fn a_send_that_panics_is_sent_again_and_a_later_release_is_sent() {
    let port = Arc::new(Scripted { panic_next: AtomicBool::new(true), ..Scripted::default() });
    let queue = idle(&port, RelayBounds::default());
    start(&queue);
    queue.push(release("a"));
    settle().await;
    assert_eq!(port.sent(), [release("a")], "the send that panicked");
    queue.push(release("b"));
    advance_settled(BACKOFF_MAX).await;
    settle().await;
    assert_eq!(port.times(&release("a")), 2, "sent again after its panic: {:?}", port.sent());
    assert_eq!(port.times(&release("b")), 1, "the later release is sent: {:?}", port.sent());
    assert_eq!(queue.unsent(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_flush_sends_at_once_whatever_backoff_a_failed_send_set() {
    let port = Arc::new(Scripted { failing: AtomicUsize::new(1), ..Scripted::default() });
    let queue = idle(&port, RelayBounds::default());
    start(&queue);
    queue.push(release("a"));
    settle().await;
    assert_eq!(queue.unsent(), 1, "the failed send is queued again, backing off");
    let flush = queue.flush(Duration::from_secs(1)).await;
    assert_eq!(flush, ReleaseFlush { queued: 1, given_up: 0, elapsed: Duration::ZERO });
    assert_eq!(port.sent(), [release("a"), release("a")]);
}

#[tokio::test(start_paused = true)]
async fn a_flush_gives_up_what_is_still_queued_at_its_bound() {
    let port = Arc::new(Scripted { down: AtomicBool::new(true), ..Scripted::default() });
    let queue = idle(&port, RelayBounds::default());
    start(&queue);
    queue.push(release("a"));
    queue.push(far("b", AnchorSideId::Caller, 49180));
    let within = Duration::from_millis(500);
    let flush = queue.flush(within).await;
    assert_eq!(flush, ReleaseFlush { queued: 2, given_up: 2, elapsed: within });
    assert_eq!(queue.given_up(), GivenUp { releases: 1, statements: 1 });
    assert_eq!(queue.unsent(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_stopped_queue_sends_and_flushes_nothing() {
    let port = Arc::new(Scripted::default());
    let queue = idle(&port, RelayBounds::default());
    queue.push(release("a"));
    queue.stop();
    queue.push(release("b"));
    start(&queue);
    settle().await;
    assert_eq!(queue.unsent(), 0, "a crash loses the queue");
    assert_eq!(queue.flush(Duration::from_secs(1)).await, ReleaseFlush::default());
    assert!(port.sent().is_empty());
}
