use std::collections::{BTreeSet, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use async_trait::async_trait;
use sip_clock::testkit::advance_settled;
use tokio::sync::Semaphore;

use super::line::{Refusal, BACKOFF_INITIAL, BACKOFF_MAX};
use super::pool::supervised;
use super::*;
use crate::anchor::{
    AnchorGrant, AnchorRefused, AnchorSideId, Answer, Direction, Far, Open, Probe, Release,
    SessionReport, Unaddressed,
};

mod answers;
mod holds;
mod horizon;
mod late;
mod records;
mod settles;

/// A relay port that logs every command sent and answers it, fails it,
/// panics on it or never answers it, at the test's say.
#[derive(Default)]
struct Scripted {
    sent: Mutex<Vec<AnchorCommand>>,
    /// Sends left to fail before one is answered.
    failing: AtomicUsize,
    down: AtomicBool,
    /// The names whose every send fails at once.
    refused: Mutex<HashSet<String>>,
    /// The next send is never answered.
    hang_next: AtomicBool,
    /// The next send panics.
    panic_next: AtomicBool,
    /// The names whose every send is never answered.
    hung: Mutex<HashSet<String>>,
    /// When set, a send is answered only once the test lets one go.
    gate: Option<Semaphore>,
    /// How long each send takes to be answered.
    delay: Duration,
    /// The names sending now, and the most at once.
    active: Mutex<Vec<String>>,
    most: AtomicUsize,
    /// A name sent while one of its sends was in flight.
    overlapped: AtomicBool,
    /// The names whose release it was told is given up.
    given_up: Mutex<Vec<String>>,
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
        let name = command.session().to_string();
        let _active = Active::enter(self, &name);
        if self.hang_next.swap(false, Ordering::SeqCst) || self.hung.lock().unwrap().contains(&name)
        {
            std::future::pending::<()>().await;
        }
        if let Some(gate) = &self.gate {
            gate.acquire().await.unwrap().forget();
        }
        tokio::time::sleep(self.delay).await;
        let failing = self.failing.load(Ordering::SeqCst);
        if failing > 0 {
            self.failing.store(failing - 1, Ordering::SeqCst);
            return Err(Unreachable("scripted".to_string()));
        }
        if self.down.load(Ordering::SeqCst) || self.refused.lock().unwrap().contains(&name) {
            return Err(Unreachable("scripted".to_string()));
        }
        Ok(match command {
            AnchorCommand::Release(_) => Answer::Released(SessionReport::default()),
            AnchorCommand::Far(_) | AnchorCommand::Unaddressed(_) => Answer::Taken,
        })
    }

    fn release_given_up(&self, session: &str) {
        self.given_up.lock().unwrap().push(session.to_string());
    }

    async fn list(&self) -> Result<BTreeSet<String>, Unreachable> {
        Ok(BTreeSet::new())
    }

    async fn probe(&self) -> Result<Probe, Unreachable> {
        Ok(Probe::default())
    }
}

/// A name sending on a [`Scripted`] port, until dropped.
struct Active<'a>(&'a Scripted, String);

impl<'a> Active<'a> {
    fn enter(port: &'a Scripted, name: &str) -> Self {
        let mut active = port.active.lock().unwrap();
        if active.iter().any(|sending| sending == name) {
            port.overlapped.store(true, Ordering::SeqCst);
        }
        active.push(name.to_string());
        port.most.fetch_max(active.len(), Ordering::SeqCst);
        Self(port, name.to_string())
    }
}

impl Drop for Active<'_> {
    fn drop(&mut self) {
        let mut active = self.0.active.lock().unwrap();
        if let Some(at) = active.iter().position(|sending| *sending == self.1) {
            active.remove(at);
        }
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

    /// The names sent at least once.
    fn names(&self) -> HashSet<String> {
        self.sent.lock().unwrap().iter().map(|sent| sent.session().to_string()).collect()
    }

    fn gated() -> Self {
        Self { gate: Some(Semaphore::new(0)), ..Self::default() }
    }

    fn let_go(&self, sends: usize) {
        if let Some(gate) = &self.gate {
            gate.add_permits(sends);
        }
    }
}

/// A queue on `port` under `bounds`, its dispatcher not started.
fn idle(port: &Arc<Scripted>, bounds: RelayBounds) -> Arc<CommandQueue> {
    CommandQueue::new(port.clone(), &bounds, Box::new(|_| {}))
}

/// `queue`'s dispatcher, started.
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

/// The counts with `releases` and `statements` given up, and nothing else.
fn given_up(queue: &CommandQueue) -> (u64, u64) {
    let counts = queue.counts();
    (counts.releases_given_up, counts.statements_given_up)
}

/// The queue is filled before its dispatcher runs: what it holds is what it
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

/// The queue is filled before its dispatcher runs.
#[tokio::test(start_paused = true)]
async fn the_newer_statement_of_a_side_stands_a_far_address_or_an_unaddressed_side() {
    let port = Arc::new(Scripted::default());
    let queue = idle(&port, RelayBounds::default());
    queue.push(unaddressed("a", AnchorSideId::Caller));
    queue.push(far("a", AnchorSideId::Caller, 49170));
    queue.push(far("b", AnchorSideId::Caller, 49180));
    queue.push(unaddressed("b", AnchorSideId::Caller));
    assert_eq!(queue.commands(), 2, "one statement per side");
    start(&queue);
    settle().await;
    assert_eq!(port.times(&far("a", AnchorSideId::Caller, 49170)), 1);
    assert_eq!(port.times(&unaddressed("b", AnchorSideId::Caller)), 1);
    assert_eq!(port.sent().len(), 2, "the older statements are not sent: {:?}", port.sent());
}

/// The queue is filled before its dispatcher runs.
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
    assert_eq!(port.times(&release("a")), 1);
    assert_eq!(port.times(&far("b", AnchorSideId::Caller, 49180)), 1);
    assert_eq!(port.sent().len(), 2, "{:?}", port.sent());
    assert_eq!(queue.commands(), 0);
}

/// The queue is filled before its dispatcher runs.
#[tokio::test(start_paused = true)]
async fn a_full_queue_refuses_an_opening_and_keeps_every_release() {
    let port = Arc::new(Scripted::default());
    let queue = idle(&port, RelayBounds { queue_cap: 2, ..RelayBounds::default() });
    queue.push(far("a", AnchorSideId::Caller, 49170));
    assert_eq!(queue.admit(), Ok(()), "one name of two");
    queue.push(far("a", AnchorSideId::Callee, 5004));
    queue.push(far("b", AnchorSideId::Caller, 49180));
    assert_eq!(queue.admit(), Err(Refusal::Full), "two names: full");
    for name in ["c", "d", "a"] {
        queue.push(release(name));
    }
    assert_eq!(queue.commands(), 4, "every release is kept, past the cap");
    assert_eq!(queue.admit(), Err(Refusal::Full));
    start(&queue);
    settle().await;
    let expected =
        [release("a"), far("b", AnchorSideId::Caller, 49180), release("c"), release("d")];
    for command in &expected {
        assert_eq!(port.times(command), 1, "{command:?} in {:?}", port.sent());
    }
    assert_eq!(port.sent().len(), expected.len());
    assert_eq!(queue.admit(), Ok(()), "an empty queue admits an opening again");
    assert_eq!(queue.counts().refused_full, 2);
    assert_eq!(given_up(&queue), (0, 0));
}

/// The queue is filled before its dispatcher runs.
#[tokio::test(start_paused = true)]
async fn an_opening_is_refused_while_more_commands_wait_than_the_admission_bound() {
    let port = Arc::new(Scripted::default());
    let queue = idle(&port, RelayBounds { admit_pending: 2, ..RelayBounds::default() });
    queue.push(far("a", AnchorSideId::Caller, 49170));
    queue.push(far("b", AnchorSideId::Caller, 49180));
    assert_eq!(queue.admit(), Ok(()), "two waiting: not more than the bound");
    queue.push(release("c"));
    assert_eq!(queue.admit(), Err(Refusal::Behind), "three waiting");
    assert_eq!(queue.backlog().waiting, 3);
    start(&queue);
    settle().await;
    assert_eq!(queue.admit(), Ok(()), "sent: admitted again");
    let counts = queue.counts();
    assert_eq!((counts.refused_behind, counts.refused_full), (1, 0));
}

/// The queue is filled before its dispatcher runs.
#[tokio::test(start_paused = true)]
async fn an_opening_is_refused_once_the_oldest_waiting_command_waited_past_the_admission_wait() {
    let port = Arc::new(Scripted::default());
    let bounds = RelayBounds::default();
    let queue = idle(&port, bounds);
    queue.push(far("a", AnchorSideId::Caller, 49170));
    tokio::time::advance(bounds.admit_wait).await;
    queue.push(far("b", AnchorSideId::Caller, 49180));
    assert_eq!(queue.admit(), Ok(()), "waited the bound, not past it");
    tokio::time::advance(Duration::from_millis(1)).await;
    assert_eq!(queue.admit(), Err(Refusal::Behind));
    assert_eq!(queue.backlog().oldest_wait, bounds.admit_wait + Duration::from_millis(1));
    start(&queue);
    settle().await;
    assert_eq!(queue.admit(), Ok(()));
}

/// One name's send hangs to its bound while the relay answers another: the
/// command queued again waits its own name's backoff, then its own send in
/// flight, and neither is a wait for a place: openings are admitted.
#[tokio::test(start_paused = true)]
async fn one_name_whose_send_fails_while_the_relay_answers_holds_no_opening_back() {
    let port = Arc::new(Scripted::default());
    port.hung.lock().unwrap().insert("a".to_string());
    let bounds = RelayBounds { admit_wait: BACKOFF_INITIAL / 2, ..RelayBounds::default() };
    let queue = idle(&port, bounds);
    start(&queue);
    queue.push(far("a", AnchorSideId::Caller, 49170));
    queue.push(far("b", AnchorSideId::Caller, 49180));
    settle().await;
    advance_settled(bounds.send).await;
    assert_eq!(queue.backlog().waiting, 1, "a is queued again, backing off alone");
    advance_settled(bounds.admit_wait + Duration::from_millis(1)).await;
    assert_eq!(queue.admit(), Ok(()), "a waits its own backoff, not a place");
    assert_eq!(queue.backlog().oldest_wait, Duration::ZERO);
    advance_settled(BACKOFF_INITIAL).await;
    assert_eq!(port.times(&far("a", AnchorSideId::Caller, 49170)), 2, "a's second send hangs");
    advance_settled(bounds.admit_wait + Duration::from_millis(1)).await;
    assert_eq!(queue.admit(), Ok(()), "a waits its own send in flight");
    assert_eq!(queue.counts().refused_behind, 0);
}

/// The relay answers nothing: the whole queue backs off, and a command
/// handed over meanwhile waits for a place; once it waited past the
/// admission wait, every opening is refused until the relay answers.
#[tokio::test(start_paused = true)]
async fn a_relay_that_answers_nothing_holds_openings_back_through_the_queue_s_backoff() {
    let port = Arc::new(Scripted { failing: AtomicUsize::new(1), ..Scripted::default() });
    let bounds = RelayBounds { admit_wait: BACKOFF_INITIAL / 2, ..RelayBounds::default() };
    let queue = idle(&port, bounds);
    start(&queue);
    queue.push(far("a", AnchorSideId::Caller, 49170));
    settle().await;
    assert_eq!(queue.backlog().waiting, 1, "queued again, the whole queue backing off");
    queue.push(far("b", AnchorSideId::Caller, 49180));
    advance_settled(bounds.admit_wait + Duration::from_millis(1)).await;
    assert_eq!(queue.admit(), Err(Refusal::Behind), "b waited past the bound for a place");
    advance_settled(BACKOFF_INITIAL).await;
    assert_eq!(port.sent().len(), 3, "both sent past the queue's backoff");
    assert_eq!(queue.admit(), Ok(()), "answered: admitted again");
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
    assert_eq!(given_up(&queue), (0, 0));

    advance_settled(BACKOFF_MAX).await;
    settle().await;
    assert_eq!(queue.commands(), 0, "given up at the first failed send past the bound");
    assert_eq!(given_up(&queue), (1, 0));
    let sends = port.sent().len();
    assert_eq!(queue.counts().failed_sends, sends as u64, "every failed send counted");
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
    assert_eq!(given_up(&queue), (0, 0), "the far address was dropped, not given up");

    advance_settled(Duration::from_secs(4)).await;
    assert_eq!(queue.commands(), 0);
    assert_eq!(given_up(&queue), (1, 0));
}

/// A name whose sends fail while the relay answers the others waits its
/// own backoff, and holds no other name.
#[tokio::test(start_paused = true)]
async fn a_name_whose_sends_fail_backs_off_alone_while_the_relay_answers_the_others() {
    let port = Arc::new(Scripted::default());
    port.refused.lock().unwrap().insert("a".to_string());
    let queue = idle(&port, RelayBounds::default());
    start(&queue);
    queue.push(release("a"));
    queue.push(far("b", AnchorSideId::Caller, 49180));
    settle().await;
    advance_settled(BACKOFF_INITIAL / 2).await;
    queue.push(far("c", AnchorSideId::Caller, 49190));
    settle().await;
    assert_eq!(port.times(&far("c", AnchorSideId::Caller, 49190)), 1, "c is not held");
    assert_eq!(port.times(&release("a")), 1, "a waits its own backoff");
    advance_settled(BACKOFF_INITIAL / 2).await;
    assert_eq!(port.times(&release("a")), 2, "sent again at its backoff's end");
    advance_settled(BACKOFF_INITIAL * 2).await;
    assert_eq!(port.times(&release("a")), 3, "its backoff doubles: {:?}", port.sent());
}

/// A name failing alone while the relay answers others is given up at its
/// own failed send past its retry bound: it is not resent for ever.
#[tokio::test(start_paused = true)]
async fn a_name_failing_alone_is_given_up_at_its_own_failed_send_past_its_retry_bound() {
    let port = Arc::new(Scripted::default());
    port.refused.lock().unwrap().insert("a".to_string());
    let retry = Duration::from_secs(2);
    let queue = idle(&port, RelayBounds { retry, ..RelayBounds::default() });
    start(&queue);
    queue.push(release("a"));
    for tick in 0..12u16 {
        advance_settled(Duration::from_millis(500)).await;
        queue.push(far("b", AnchorSideId::Caller, 49180 + tick));
    }
    settle().await;
    assert_eq!(queue.commands(), 0, "{:?}", port.sent());
    assert_eq!(given_up(&queue), (1, 0), "a's release, given up; none of b's");
    let sends = port.times(&release("a"));
    assert!((4..=6).contains(&sends), "backing off, not a tight loop: {sends} sends");
}

/// The relay is down for 1.4 s, then answers each send in 300 ms: the
/// backlog of releases handed over at the start drains past its retry
/// bound, and the first send started after the relay is back hangs to its
/// bound: no release is given up at that failed send, since the relay
/// answered within the retry bound, and the hung one's own failures began
/// at its bound. Each is sent and answered.
#[tokio::test(start_paused = true)]
async fn a_command_never_tried_while_the_relay_answers_is_not_given_up() {
    let delay = Duration::from_millis(300);
    let port = Arc::new(Scripted { down: AtomicBool::new(true), delay, ..Scripted::default() });
    let retry = Duration::from_secs(2);
    let bounds = RelayBounds { retry, in_flight: 2, ..RelayBounds::default() };
    let queue = idle(&port, bounds);
    start(&queue);
    let names: Vec<String> = (0..20).map(|n| format!("r{n}")).collect();
    for name in &names {
        queue.push(release(name));
    }
    advance_settled(Duration::from_millis(1_400)).await;
    port.down.store(false, Ordering::SeqCst);
    port.hang_next.store(true, Ordering::SeqCst);
    advance_settled(delay * 20 + bounds.send).await;
    assert_eq!(queue.commands(), 0, "the backlog drained");
    assert_eq!(given_up(&queue), (0, 0), "nothing given up");
    assert_eq!(queue.counts().failed_sends, 5, "four while down, one hung");
    for name in &names {
        assert!(port.times(&release(name)) >= 1, "{name} was sent");
    }
}

/// A dead relay starves no name: every command is given up one retry
/// bound, one backoff and one send bound after its hand-over at most,
/// whether it was ever tried or not.
#[tokio::test(start_paused = true)]
async fn a_dead_relay_gives_up_every_command_one_retry_bound_after_its_hand_over() {
    let port = Arc::new(Scripted { down: AtomicBool::new(true), ..Scripted::default() });
    let retry = Duration::from_secs(2);
    let bounds = RelayBounds { retry, in_flight: 2, ..RelayBounds::default() };
    let queue = idle(&port, bounds);
    start(&queue);
    for n in 0..40 {
        queue.push(release(&format!("r{n}")));
    }
    advance_settled(retry + BACKOFF_MAX + bounds.send).await;
    assert_eq!(queue.commands(), 0);
    assert_eq!(given_up(&queue), (40, 0));
    assert!(port.names().len() < 40, "some were never tried: {}", port.names().len());
}

/// A full pool of sends failing together is one round: the queue backs off
/// once, and the next round leaves one initial backoff later.
#[tokio::test(start_paused = true)]
async fn a_round_of_sends_failing_together_backs_the_queue_off_once() {
    let port = Arc::new(Scripted { down: AtomicBool::new(true), ..Scripted::default() });
    let queue = idle(&port, RelayBounds::default());
    for n in 0..16 {
        queue.push(release(&format!("r{n}")));
    }
    start(&queue);
    settle().await;
    assert_eq!(port.sent().len(), 16, "the pool's first round");
    advance_settled(BACKOFF_INITIAL).await;
    assert_eq!(port.sent().len(), 32, "the second round, one initial backoff later");
    advance_settled(BACKOFF_INITIAL * 2).await;
    assert_eq!(port.sent().len(), 48, "the third, the backoff doubled once");
}

/// The relay answers two sends, then dies, with a backlog handed over
/// before its last answer: every command left is given up one retry bound,
/// one backoff and one send bound after that last answer at most, whether
/// it was ever tried or not.
#[tokio::test(start_paused = true)]
async fn a_relay_that_dies_after_answering_gives_up_its_backlog_one_retry_bound_later() {
    let delay = Duration::from_millis(10);
    let port = Arc::new(Scripted { delay, ..Scripted::default() });
    let retry = Duration::from_secs(2);
    let bounds = RelayBounds { retry, in_flight: 2, ..RelayBounds::default() };
    let queue = idle(&port, bounds);
    for n in 0..40 {
        queue.push(release(&format!("r{n}")));
    }
    start(&queue);
    advance_settled(delay).await;
    port.down.store(true, Ordering::SeqCst);
    assert_eq!(port.names().len(), 4, "two answered, two more sent");
    advance_settled(retry + BACKOFF_MAX + bounds.send).await;
    assert_eq!(queue.commands(), 0, "{} sent", port.sent().len());
    assert_eq!(given_up(&queue), (38, 0));
    assert!(port.names().len() < 40, "some were never tried: {}", port.names().len());
}

#[tokio::test(start_paused = true)]
async fn the_pool_sends_up_to_its_bound_one_per_name_the_oldest_hand_over_first() {
    let port = Arc::new(Scripted::gated());
    let queue = idle(&port, RelayBounds { in_flight: 3, ..RelayBounds::default() });
    let tick = Duration::from_millis(1);
    let pushes = [
        far("n0", AnchorSideId::Caller, 49170),
        far("n1", AnchorSideId::Caller, 49172),
        far("n2", AnchorSideId::Caller, 49174),
        far("n3", AnchorSideId::Caller, 49176),
        far("n0", AnchorSideId::Callee, 5004),
        far("n4", AnchorSideId::Caller, 49178),
    ];
    for command in &pushes {
        queue.push(command.clone());
        tokio::time::advance(tick).await;
    }
    start(&queue);
    settle().await;
    assert_eq!(port.sent(), pushes[..3], "three at once, by hand-over");
    for answered in 1..=3 {
        port.let_go(1);
        settle().await;
        assert_eq!(port.sent().len(), 3 + answered);
    }
    let order = [&pushes[..4], &pushes[4..]].concat();
    assert_eq!(port.sent(), order, "n0's second command after n3, handed over earlier");
    port.let_go(3);
    settle().await;
    assert_eq!(port.most.load(Ordering::SeqCst), 3, "never more than the pool");
    assert!(!port.overlapped.load(Ordering::SeqCst), "never two sends of one name at once");
    assert_eq!(queue.commands(), 0);
}

/// The pool has room, but a name's next command waits for the answer to
/// the one it has in flight: its order holds.
#[tokio::test(start_paused = true)]
async fn a_name_sends_one_command_at_a_time_whatever_room_the_pool_has() {
    let port = Arc::new(Scripted::gated());
    let queue = idle(&port, RelayBounds::default());
    let (caller, callee) =
        (far("a", AnchorSideId::Caller, 49170), far("a", AnchorSideId::Callee, 5004));
    queue.push(caller.clone());
    queue.push(callee.clone());
    start(&queue);
    settle().await;
    let first = port.sent();
    assert_eq!(
        first,
        std::slice::from_ref(&caller),
        "the callee side waits for the caller's answer"
    );
    port.let_go(1);
    settle().await;
    assert_eq!(port.sent(), [caller, callee]);
    port.let_go(1);
    settle().await;
    assert_eq!(queue.commands(), 0);
    assert!(!port.overlapped.load(Ordering::SeqCst));
}

/// A call's far address handed over behind one name whose sends hang is
/// sent at once: the slow name holds one place of the pool only.
#[tokio::test(start_paused = true)]
async fn a_hung_send_holds_its_own_name_only() {
    let port = Arc::new(Scripted::default());
    port.hung.lock().unwrap().insert("slow".to_string());
    let bounds = RelayBounds::default();
    let queue = idle(&port, bounds);
    start(&queue);
    queue.push(release("slow"));
    settle().await;
    for n in 0..40u16 {
        queue.push(far(&format!("n{n}"), AnchorSideId::Caller, 49170 + n));
    }
    settle().await;
    assert_eq!(port.names().len(), 41, "every other name is sent while the slow one hangs");
    assert_eq!(queue.backlog(), RelayBacklog { in_flight: 1, ..RelayBacklog::default() });
    advance_settled(bounds.send).await;
    assert_eq!(queue.counts().failed_sends, 1, "the hung send fails at its bound");
    let late = far("late", AnchorSideId::Caller, 5004);
    queue.push(late.clone());
    settle().await;
    assert_eq!(port.times(&late), 1, "the relay answered since the hung send began: no wait");
}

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
    let counts = queue.counts();
    assert_eq!((counts.restarts, counts.failed_sends), (1, 1));
}

#[tokio::test(start_paused = true)]
async fn a_send_that_panics_leaves_another_name_s_send_in_flight_alone() {
    let port = Arc::new(Scripted::gated());
    let queue = idle(&port, RelayBounds::default());
    start(&queue);
    queue.push(release("b"));
    settle().await;
    port.panic_next.store(true, Ordering::SeqCst);
    queue.push(release("a"));
    settle().await;
    assert_eq!(queue.counts().restarts, 1, "a's send panicked");
    port.let_go(2);
    settle().await;
    assert_eq!(port.times(&release("b")), 1, "b's send was not cut");
    advance_settled(BACKOFF_INITIAL).await;
    assert_eq!(port.times(&release("a")), 2);
    assert_eq!(queue.commands(), 0);
}

/// The dispatcher panics with a send in flight: the supervisor counts it,
/// fails the send so its command is queued again, and starts a dispatcher
/// that sends it.
#[tokio::test(start_paused = true)]
async fn a_dispatcher_that_panics_is_restarted_and_its_sends_in_flight_go_again() {
    let port = Arc::new(Scripted { hang_next: AtomicBool::new(true), ..Scripted::default() });
    let queue = idle(&port, RelayBounds::default());
    let first = Arc::new(AtomicBool::new(true));
    let body = {
        let (queue, first) = (queue.clone(), first.clone());
        move || {
            let (dispatch, panics) =
                (queue.clone().dispatch(), first.swap(false, Ordering::SeqCst));
            async move {
                tokio::select! {
                    () = dispatch => {}
                    () = tokio::time::sleep(Duration::from_millis(100)), if panics => {
                        panic!("the dispatcher panics");
                    }
                }
            }
        }
    };
    let supervisor = tokio::spawn({
        let queue = queue.clone();
        async move { supervised(body, || queue.recover()).await }
    });
    queue.push(release("a"));
    settle().await;
    assert_eq!(port.sent(), [release("a")], "in flight, never answered");
    advance_settled(Duration::from_millis(100)).await;
    assert_eq!(queue.backlog().waiting, 1, "the send in flight failed, its command queued");
    advance_settled(BACKOFF_INITIAL * 2).await;
    assert_eq!(port.sent(), [release("a"), release("a")], "sent again by the new dispatcher");
    let counts = queue.counts();
    assert_eq!((counts.restarts, counts.failed_sends), (1, 1));
    assert_eq!(queue.commands(), 0);
    assert!(!supervisor.is_finished(), "the supervisor goes on");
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
    assert_eq!(given_up(&queue), (1, 1));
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
