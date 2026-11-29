//! [`CommandQueue`]: the worker's queue of relay commands, keyed by session
//! name.
//!
//! A call hands its commands over and moves on; one drainer
//! ([`CommandQueue::run`]) sends them to the port one at a time. Per name the
//! queue keeps the latest `Far` of each side, and whether each side was told
//! unaddressed since its last send (a burst of either is sent once); a
//! `Release` drops every command queued for its name, and a `Far` or an
//! `Unaddressed` handed over while it is queued is dropped, its session being
//! released.
//! A name's commands leave in the order a call states them: the caller
//! side's, then the callee side's, then the release. Names leave in the order
//! they were first queued, each until it has nothing left. Only distinct
//! names fill the queue: the cap refuses a new opening once that many names
//! are queued, an opening missed and still awaited counted as one; no command
//! handed over is ever refused, and memory stays bounded by the worker's own
//! calls, each holding one name.
//!
//! A send not answered within its bound, or answered [`Unreachable`], failed:
//! the command is queued again, unless a newer one of its side or its name's
//! release took its place, and the next send waits a backoff that doubles
//! with each failure in a row, the queue's, since the relay is one endpoint.
//! At each failed send every queued command handed over one retry bound ago
//! or more is given up and counted, each by its own hand-over (a newer `Far`
//! of a side, or a release, by the newer one's): a dead relay's commands are
//! given up one retry bound, one backoff and one send bound after they were
//! handed over at most, and the reconciliation and the relay's own timeouts
//! take what is left. An answer, whatever it says, settles the command: the
//! port counts what the relay refused.
//!
//! [`CommandQueue::flush`] is a planned exit's last send, as the limiter's
//! release queue's: everything queued leaves at once, whatever backoff a
//! failed send set, and what is still queued at the bound is given up,
//! counted and logged. The queue is not replicated: a worker that crashes
//! loses it ([`CommandQueue::stop`]).

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tokio::sync::{watch, Notify};
use tokio::time::Instant;

use super::relay::RelayBounds;
use super::{
    AnchorCommand, AnchorPort, AnchorSideId, Answer, Far, Release, Unaddressed, Unreachable,
};
use crate::limiter::release_queue::ReleaseFlush;

/// The wait before the first resend after a failed send.
const BACKOFF_INITIAL: Duration = Duration::from_millis(200);

/// The longest wait between two sends while the relay keeps failing.
const BACKOFF_MAX: Duration = Duration::from_secs(5);

/// What a worker's relay command queue counted over its life.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RelayCounts {
    /// Releases given up, past the retry bound or at a planned exit: left
    /// to the reconciliation and the relay's timeouts.
    pub releases_given_up: u64,
    /// Far addresses and unaddressed sides given up.
    pub statements_given_up: u64,
    /// Sends that failed, the command queued again.
    pub retried: u64,
}

/// What the queue gave up, by kind.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct GivenUp {
    /// Releases, left to the reconciliation and the relay's timeouts.
    pub(crate) releases: u64,
    /// Far addresses and unaddressed sides.
    pub(crate) statements: u64,
}

/// What one side of a name has queued, each command with the instant it was
/// handed over.
#[derive(Default)]
struct SideQueue {
    far: Option<(Far, Instant)>,
    /// Since when the side was told unaddressed and not sent it.
    unaddressed: Option<Instant>,
}

impl SideQueue {
    fn commands(&self) -> usize {
        usize::from(self.far.is_some()) + usize::from(self.unaddressed.is_some())
    }

    /// Drop the commands handed over at or before `cutoff`; how many.
    fn drop_older_than(&mut self, cutoff: Instant) -> u64 {
        let far = self.far.take_if(|(_, at)| *at <= cutoff).is_some();
        let unaddressed = self.unaddressed.take_if(|at| *at <= cutoff).is_some();
        u64::from(far) + u64::from(unaddressed)
    }
}

/// What one name has queued, each command with the instant it was handed
/// over.
#[derive(Default)]
struct Pending {
    caller: SideQueue,
    callee: SideQueue,
    release: Option<Instant>,
}

impl Pending {
    fn side(&mut self, side: AnchorSideId) -> &mut SideQueue {
        match side {
            AnchorSideId::Caller => &mut self.caller,
            AnchorSideId::Callee => &mut self.callee,
        }
    }

    fn commands(&self) -> usize {
        self.caller.commands() + self.callee.commands() + usize::from(self.release.is_some())
    }

    /// `command`, handed over at `at`: a release drops the sides' commands,
    /// and a side's command is dropped while a release is queued.
    fn take(&mut self, command: AnchorCommand, at: Instant) {
        match command {
            AnchorCommand::Release(_) => {
                self.caller = SideQueue::default();
                self.callee = SideQueue::default();
                self.release.get_or_insert(at);
            }
            AnchorCommand::Far(far) if self.release.is_none() => {
                let side = far.side;
                self.side(side).far = Some((far, at));
            }
            AnchorCommand::Unaddressed(unaddressed) if self.release.is_none() => {
                self.side(unaddressed.side).unaddressed.get_or_insert(at);
            }
            AnchorCommand::Far(_) | AnchorCommand::Unaddressed(_) => {}
        }
    }

    /// Its next command, in the order a call states them, taken out with
    /// the instant it was handed over.
    fn take_next(&mut self, name: &str) -> Option<(AnchorCommand, Instant)> {
        for side in [AnchorSideId::Caller, AnchorSideId::Callee] {
            let queued = self.side(side);
            if let Some((far, at)) = queued.far.take() {
                return Some((AnchorCommand::Far(far), at));
            }
            if let Some(at) = queued.unaddressed.take() {
                return Some((AnchorCommand::Unaddressed(Unaddressed::new(name, side)), at));
            }
        }
        let at = self.release.take()?;
        Some((AnchorCommand::Release(Release::new(name)), at))
    }

    /// `command`, handed over at `at` and whose send failed, queued again
    /// where nothing newer took its place.
    fn put_back(&mut self, command: AnchorCommand, at: Instant) {
        match command {
            AnchorCommand::Release(_) => self.release = Some(at),
            AnchorCommand::Far(far) if self.release.is_none() => {
                let queued = self.side(far.side);
                if queued.far.is_none() {
                    queued.far = Some((far, at));
                }
            }
            AnchorCommand::Unaddressed(unaddressed) if self.release.is_none() => {
                let queued = self.side(unaddressed.side);
                queued.unaddressed = Some(queued.unaddressed.map_or(at, |since| since.min(at)));
            }
            AnchorCommand::Far(_) | AnchorCommand::Unaddressed(_) => {}
        }
    }

    /// Drop the commands handed over at or before `cutoff`, counted on
    /// `given_up`.
    fn drop_older_than(&mut self, cutoff: Instant, given_up: &mut GivenUp) {
        given_up.statements +=
            self.caller.drop_older_than(cutoff) + self.callee.drop_older_than(cutoff);
        if self.release.take_if(|at| *at <= cutoff).is_some() {
            given_up.releases += 1;
        }
    }

    /// Its commands counted as given up.
    fn give_up(&self, given_up: &mut GivenUp) {
        given_up.releases += u64::from(self.release.is_some());
        given_up.statements += (self.caller.commands() + self.callee.commands()) as u64;
    }
}

/// The command in flight.
struct InFlight {
    name: Arc<str>,
    release: bool,
}

#[derive(Default)]
struct State {
    /// The names queued, in the order they were first queued.
    order: VecDeque<Arc<str>>,
    pending: HashMap<Arc<str>, Pending>,
    /// The command in flight, until it is answered or given up.
    sending: Option<InFlight>,
    /// Failed sends in a row.
    failures: u32,
    /// No send before this instant (set by a failed send).
    retry_at: Option<Instant>,
    /// The worker crashed: nothing is sent or flushed.
    stopped: bool,
    given_up: GivenUp,
    /// Sends that failed and were queued again.
    retried: u64,
}

impl State {
    fn commands(&self) -> usize {
        self.pending.values().map(Pending::commands).sum::<usize>()
            + usize::from(self.sending.is_some())
    }

    /// Whether `name`'s command is in flight.
    fn in_flight(&self, name: &str) -> bool {
        self.sending.as_ref().is_some_and(|sending| &*sending.name == name)
    }

    /// Drop `name` from the queue once it has nothing queued or in flight.
    fn forget_if_empty(&mut self, name: &Arc<str>) {
        let idle = !self.in_flight(name);
        if idle && self.pending.get(name).is_some_and(|p| p.commands() == 0) {
            self.pending.remove(name);
            self.order.retain(|queued| queued != name);
        }
    }

    /// Give up every queued command handed over `retry` or more before
    /// `now`, and forget the names left with nothing.
    fn give_up_older_than(&mut self, retry: Duration, now: Instant) {
        let Some(cutoff) = now.checked_sub(retry) else { return };
        let before = self.given_up;
        for pending in self.pending.values_mut() {
            pending.drop_older_than(cutoff, &mut self.given_up);
        }
        if self.given_up == before {
            return;
        }
        let sending = self.sending.as_ref().map(|sending| sending.name.clone());
        self.pending.retain(|name, p| p.commands() > 0 || sending.as_ref() == Some(name));
        let pending = &self.pending;
        self.order.retain(|name| pending.contains_key(name));
        tracing::debug!(
            given_up = (self.given_up.releases + self.given_up.statements)
                - (before.releases + before.statements),
            "relay commands given up past the retry bound; the reconciliation and the relay's \
             timeouts take them"
        );
    }

    /// Give up everything queued and the command in flight, which may still
    /// land; how many commands.
    fn give_up_all(&mut self) -> usize {
        let commands = self.commands();
        for pending in self.pending.values() {
            pending.give_up(&mut self.given_up);
        }
        if let Some(sending) = self.sending.take() {
            match sending.release {
                true => self.given_up.releases += 1,
                false => self.given_up.statements += 1,
            }
        }
        self.pending.clear();
        self.order.clear();
        commands
    }
}

/// A command taken out of the queue to be sent: its name, and when it was
/// handed over.
struct Taken {
    name: Arc<str>,
    command: AnchorCommand,
    at: Instant,
}

/// What the drainer does next.
enum Step {
    Send(Taken),
    /// Nothing to send before this instant (or before a wake, when `None`).
    Wait(Option<Instant>),
}

/// The worker's queue of relay commands. See the module doc.
pub(crate) struct CommandQueue {
    port: Arc<dyn AnchorPort>,
    cap: usize,
    retry: Duration,
    send: Duration,
    state: Mutex<State>,
    /// Openings missed and still awaited for their late answer.
    late_opens: AtomicUsize,
    wake: Notify,
    /// Woken each time the queue is left empty.
    settled: Notify,
    stopped: watch::Sender<bool>,
}

impl CommandQueue {
    /// An empty queue sending through `port` under `bounds`. Nothing is
    /// sent until [`run`](Self::run) is spawned.
    pub(crate) fn new(port: Arc<dyn AnchorPort>, bounds: &RelayBounds) -> Arc<Self> {
        Arc::new(Self {
            port,
            cap: bounds.queue_cap.max(1),
            retry: bounds.retry,
            send: bounds.send,
            state: Mutex::new(State::default()),
            late_opens: AtomicUsize::new(0),
            wake: Notify::new(),
            settled: Notify::new(),
            stopped: watch::Sender::new(false),
        })
    }

    /// The queue's state. Every step keeps `order` and `pending` in step
    /// before it can panic, so a poisoned lock is taken as it is.
    fn lock(&self) -> MutexGuard<'_, State> {
        crate::poison::locked(&self.state, crate::poison::ANCHOR_COMMANDS)
    }

    /// Queue `command` and return at once (see the module doc).
    pub(crate) fn push(&self, command: AnchorCommand) {
        let mut state = self.lock();
        if state.stopped {
            return;
        }
        let name: Arc<str> = Arc::from(command.session());
        if !state.pending.contains_key(&name) {
            state.order.push_back(name.clone());
        }
        state.pending.entry(name).or_default().take(command, Instant::now());
        drop(state);
        self.wake.notify_one();
    }

    /// Whether a new opening may be tried: fewer names queued, openings
    /// missed and still awaited included, than the cap.
    pub(crate) fn admits_open(&self) -> bool {
        self.lock().pending.len() + self.late_opens.load(Ordering::Relaxed) < self.cap
    }

    /// An opening missed is awaited for its late answer until the guard
    /// drops.
    pub(crate) fn late_open(self: &Arc<Self>) -> LateOpen {
        self.late_opens.fetch_add(1, Ordering::Relaxed);
        LateOpen(self.clone())
    }

    /// The bound on an opening's wait for its late answer.
    pub(crate) fn retry(&self) -> Duration {
        self.retry
    }

    /// Resolves once the queue is stopped.
    pub(crate) async fn stopped(&self) {
        let mut stopped = self.stopped.subscribe();
        let _ = stopped.wait_for(|stopped| *stopped).await;
    }

    /// The commands queued and in flight.
    #[cfg(test)]
    pub(crate) fn commands(&self) -> usize {
        self.lock().commands()
    }

    /// The commands a flush still has to send: none once stopped.
    pub(crate) fn unsent(&self) -> usize {
        let state = self.lock();
        if state.stopped {
            0
        } else {
            state.commands()
        }
    }

    /// What the queue counted so far.
    pub(crate) fn counts(&self) -> RelayCounts {
        let state = self.lock();
        RelayCounts {
            releases_given_up: state.given_up.releases,
            statements_given_up: state.given_up.statements,
            retried: state.retried,
        }
    }

    /// What the queue gave up so far.
    #[cfg(test)]
    pub(crate) fn given_up(&self) -> GivenUp {
        self.lock().given_up
    }

    /// The sends that failed and were queued again so far.
    #[cfg(test)]
    pub(crate) fn retried(&self) -> u64 {
        self.lock().retried
    }

    /// The worker crashed: the queue is lost as it stands, a flush returns
    /// at once, and an opening awaited for its late answer is dropped.
    pub(crate) fn stop(&self) {
        self.lock().stopped = true;
        self.stopped.send_replace(true);
        self.settled.notify_waiters();
    }

    /// A planned exit's last send: everything queued leaves now, whatever
    /// backoff a failed send set, and the flush returns once the queue is
    /// empty or `within` has passed; what is still queued then, the command
    /// in flight included, is given up, counted and logged. A stopped queue
    /// has nothing to flush.
    pub(crate) async fn flush(&self, within: Duration) -> ReleaseFlush {
        let start = Instant::now();
        let deadline = start + within;
        let queued = {
            let mut state = self.lock();
            if state.stopped {
                return ReleaseFlush::default();
            }
            state.failures = 0;
            state.retry_at = None;
            state.commands()
        };
        self.wake.notify_one();
        loop {
            let settled = self.settled.notified();
            tokio::pin!(settled);
            settled.as_mut().enable();
            let (empty, stopped) = {
                let state = self.lock();
                (state.commands() == 0, state.stopped)
            };
            if stopped {
                return ReleaseFlush::default();
            }
            if empty {
                return ReleaseFlush { queued, given_up: 0, elapsed: start.elapsed() };
            }
            tokio::select! {
                _ = settled => {}
                _ = tokio::time::sleep_until(deadline) => break,
            }
        }
        let given_up = self.give_up_all();
        ReleaseFlush { queued, given_up, elapsed: start.elapsed() }
    }

    /// Give up everything queued and the command in flight, counted and
    /// logged; how many commands.
    fn give_up_all(&self) -> usize {
        let given_up = self.lock().give_up_all();
        if given_up > 0 {
            tracing::warn!(
                given_up,
                "relay commands given up at exit; the reconciliation and the relay's timeouts \
                 take them"
            );
        }
        given_up
    }

    /// The drainer, until the task is aborted with the worker.
    pub(crate) async fn run(self: Arc<Self>) {
        loop {
            match self.step(Instant::now()) {
                Step::Send(taken) => {
                    let sent = self.port.send(&taken.command);
                    let answer = tokio::time::timeout(self.send, sent).await.unwrap_or_else(|_| {
                        Err(Unreachable("the relay did not answer within the bound".to_string()))
                    });
                    self.settle(taken, answer, Instant::now());
                }
                Step::Wait(Some(at)) => {
                    tokio::select! {
                        _ = self.wake.notified() => {}
                        _ = tokio::time::sleep_until(at) => {}
                    }
                }
                Step::Wait(None) => self.wake.notified().await,
            }
        }
    }

    /// The next command to send, or until when to wait.
    fn step(&self, now: Instant) -> Step {
        let mut state = self.lock();
        if state.stopped {
            return Step::Wait(None);
        }
        if let Some(at) = state.retry_at.filter(|at| *at > now) {
            return Step::Wait(Some(at));
        }
        while let Some(name) = state.order.front().cloned() {
            let next = state.pending.get_mut(&name).and_then(|p| p.take_next(&name));
            if let Some((command, at)) = next {
                let release = matches!(command, AnchorCommand::Release(_));
                state.sending = Some(InFlight { name: name.clone(), release });
                return Step::Send(Taken { name, command, at });
            }
            state.forget_if_empty(&name);
            if state.order.front() == Some(&name) {
                state.order.pop_front();
            }
        }
        Step::Wait(None)
    }

    /// Apply a send's outcome: an answer settles the command; a failure
    /// queues it again and backs off, giving up what waited past the retry
    /// bound.
    fn settle(&self, taken: Taken, answer: Result<Answer, Unreachable>, now: Instant) {
        let Taken { name, command, at } = taken;
        let name = &name;
        let mut state = self.lock();
        state.sending = None;
        match answer {
            Ok(_) => {
                state.failures = 0;
                state.retry_at = None;
            }
            Err(_) => {
                if let Some(pending) = state.pending.get_mut(name) {
                    pending.put_back(command, at);
                }
                state.retried += 1;
                state.failures = state.failures.saturating_add(1);
                state.retry_at = Some(sip_clock::deadline::after(now, backoff(state.failures)));
                state.give_up_older_than(self.retry, now);
            }
        }
        state.forget_if_empty(name);
        if state.commands() == 0 {
            self.settled.notify_waiters();
        }
    }
}

/// An opening missed and still awaited for its late answer: it counts
/// toward the queue's cap until dropped.
pub(crate) struct LateOpen(Arc<CommandQueue>);

impl LateOpen {
    /// The queue the late answer's release goes to.
    pub(crate) fn queue(&self) -> &CommandQueue {
        &self.0
    }
}

impl Drop for LateOpen {
    fn drop(&mut self) {
        self.0.late_opens.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The wait after `failures` consecutive failed sends.
fn backoff(failures: u32) -> Duration {
    let doublings = failures.saturating_sub(1).min(16);
    BACKOFF_INITIAL.saturating_mul(1 << doublings).min(BACKOFF_MAX)
}

#[cfg(test)]
mod tests;
