//! [`CommandQueue`]: the worker's queue of relay commands, keyed by session
//! name.
//!
//! A call hands its commands over and moves on. Per name the queue keeps the
//! latest statement of each side, a far address or an unaddressed side, the
//! newer replacing the older, so a burst is sent once; a `Release` drops
//! every statement queued for its name, and nothing handed over for the name
//! after it is queued, but the release an opening awaited past its bound owes
//! ([`CommandQueue::release_again`]). A name's commands leave in the order a
//! call states them: the caller side's, then the callee side's, then the
//! release; but a secured side stated while the other had nothing to send
//! leaves first. A name held ([`CommandQueue::hold`]) sends nothing until it
//! is let go.
//!
//! The dispatcher ([`CommandQueue::run`], `pool`) sends up to `in_flight`
//! commands at once, at most one per name, so a name's order holds and a
//! slow name holds no other; among the names that may send, the one whose
//! oldest queued command was handed over first goes first. Each send is a
//! task of its own: one that panics, or is not answered within the send
//! bound, costs its own command only, which is queued again and counted, and
//! the dispatcher, supervised, never ends while the worker serves.
//!
//! A failed send (unanswered, [`Unreachable`] or panicked) queues its command
//! again, unless a newer statement of its side or its name's release took
//! its place, which drops it uncounted; its name waits a backoff that
//! doubles with its own failures in a row, and every name waits it too when
//! no send was answered since the failed one started, doubled once per
//! round of sends. A command still to be sent is given up and counted at a
//! failed send of its own once its hand-over and the first of its name's
//! failed sends in a row are both one retry bound ago, and at any failed
//! send once its hand-over and the relay's last answer are both one retry
//! bound ago. So a command that waits its turn while the relay answers is
//! not given up, a name failing alone while the relay answers the others is
//! given up one retry bound after its failures began, and a dead relay's
//! commands are all given up one retry bound, one backoff and one send
//! bound after the later of their hand-over and its last answer at most,
//! tried or not. An answer, whatever it says, settles the command. A far
//! address the relay answers it holds no session for posts its name's
//! session-gone event to the worker's calls (`gone`); a statement (a far
//! address or an unaddressed side) it refuses is counted; a release is not
//! read, a release answered not held having its session gone as it wanted.
//!
//! Admission: a new opening is refused once the queue holds `queue_cap`
//! names, an opening missed and still awaited counted as one (its memory
//! bound), and before that once more than `admit_pending` commands wait to
//! be sent or one that could be sent waited more than `admit_wait` for a
//! place, from its hand-over or the end of its name's own backoff, whichever
//! is later: a pool kept full, or the whole queue backing off from a relay
//! that answers nothing, makes commands wait; one name failing or slow
//! alone does not. No command handed over is ever refused or dropped for
//! room. Every opening refused, at admission or past it (`opening`), is
//! counted by its reason and logged in an episode of the relay pair's
//! ([`CommandQueue::refused`]).
//!
//! [`CommandQueue::flush`] is a planned exit's last send, as the limiter's
//! release queue's: every backoff is cleared, and the flush returns once
//! nothing is queued, in flight or awaited as a late opening, or at its
//! bound, where what is left is given up, counted and logged; a name whose
//! send was given up in flight sends nothing more until that send settles.
//! The queue is not replicated: a worker that crashes loses it
//! ([`CommandQueue::stop`]).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tokio::sync::{watch, Notify};
use tokio::time::Instant;

use super::gone::{GoneOutcome, GoneSource, SessionsGone};
use super::key_counts::{KeyRenewals, KeysRefusedCounts};
use super::record::{Recorder, SessionEnd};
use super::relay::RelayBounds;
use super::{
    AnchorCommand, AnchorPort, AnchorSideId, KeysRefused, Release, SessionReport, Unreachable,
};
use crate::limiter::release_queue::ReleaseFlush;
use b2bua_core::anchor::RenewalCause;
use b2bua_sdk::event::CallEvent;
use line::State;
pub(crate) use line::{Refusal, BACKOFF_MAX};
pub(crate) use pool::supervised;

mod line;
mod pool;

/// Where the queue posts the session-gone event of a far address answered
/// not held, and the events of the relay's notices: the worker's re-entry into
/// its calls.
pub(crate) type GonePost = Box<dyn Fn(CallEvent) + Send + Sync>;

/// What a worker's relay command queue counted over its life: its
/// commands, every new call's opening granted, every one refused, once, by
/// its reason, every release by the relay's answer, every session found
/// gone, by where it was learnt and what the router's gate made of it, and
/// the media records written and dropped.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RelayCounts {
    /// Openings the relay granted, each a session opened for a new call.
    /// The releases may count more: an opening the relay refused still
    /// owes its release; a release given up may be followed by that of the
    /// session told silent; and an opening or a renewal missed, never counted
    /// here, has a release of its own beside the call's: when it lands
    /// granted, or once refused or given up if its call released it.
    pub sessions_opened: u64,
    /// Releases the relay answered with a report of what the session
    /// carried.
    pub releases_reported: u64,
    /// Releases the relay answered released, reporting no side.
    pub releases_unreported: u64,
    /// Releases the relay answered that it held no session of that name.
    pub releases_not_held: u64,
    /// Releases the relay refused: it may still hold the session.
    pub releases_refused: u64,
    /// Releases given up, past the retry bound or at a planned exit, an
    /// opening still awaited for its late answer at the exit included: left
    /// to the reconciliation and the relay's timeouts.
    pub releases_given_up: u64,
    /// Far addresses and unaddressed sides given up: the relay may never be
    /// told that side, and its party's media is not heard until the call's
    /// next description.
    pub statements_given_up: u64,
    /// Openings, and renewals of a side's keys, still unanswered one retry
    /// bound after their own: the relay may apply them later, its timeouts
    /// alone ending a session they make past the one release sent then.
    pub openings_given_up: u64,
    /// Sends that failed: unanswered within the send bound, answered
    /// unreachable, or panicked.
    pub failed_sends: u64,
    /// Sends, dispatchers, notice drains and media record writers that
    /// panicked, each going on: a send's or a dispatcher's commands queued
    /// again; a drain's notice in hand lost, the rest of its inbox kept; a
    /// writer's record in hand dropped, the rest of its buffer kept.
    pub restarts: u64,
    /// Openings refused because the queue held its cap of names.
    pub refused_full: u64,
    /// Openings refused because the queue was behind: more than
    /// `admit_pending` commands waiting, or the oldest waiting more than
    /// `admit_wait`.
    pub refused_behind: u64,
    /// Openings refused because the breaker was open: the relay not asked.
    pub refused_breaker_open: u64,
    /// Openings the relay did not answer within their own bound, each a
    /// miss of the breaker's.
    pub refused_unanswered: u64,
    /// Openings the setup budget ran out on before their own bound did.
    pub refused_budget_spent: u64,
    /// Openings the relay answered with a refusal.
    pub refused_by_relay: u64,
    /// Descriptions refused for their media keys.
    pub keys_refused: KeysRefusedCounts,
    /// Renewals of a side's keys the relay granted.
    pub renewals_granted: KeyRenewals,
    /// Renewals of a side's keys refused, unanswered in time or not asked:
    /// the leg to dial was refused, or the call ended.
    pub renewals_refused: KeyRenewals,
    /// Far addresses and unaddressed sides the relay refused: the call goes
    /// on, the relay keeping what that side stated before.
    pub statements_refused: u64,
    /// Sessions the relay no longer holds, each counted once at the router's
    /// gate ([`SessionsGone`]).
    pub sessions_gone: SessionsGone,
    /// Relay notices the host delivered while the worker's notice inbox was
    /// full: dropped, their calls going on until a far address of theirs is
    /// answered not held or they end by other means.
    pub notices_dropped: u64,
    /// Messages not sent because they state a media key that may not leave
    /// on their leg, each a defect of the call that composed it (ADR-0095).
    pub keys_stopped: u64,
    /// Media records the sink wrote.
    pub records_written: u64,
    /// Media records dropped because the worker's record buffer was full:
    /// a sink slower than the releases.
    pub records_dropped_full: u64,
    /// Media records the sink refused, or whose write panicked.
    pub records_dropped_refused: u64,
    /// Media records not written when a planned exit's flush reached its
    /// bound, and every record handed after it.
    pub records_dropped_exit: u64,
}

impl RelayCounts {
    /// The releases counted, by every answer and given up.
    pub fn releases(&self) -> u64 {
        self.releases_reported
            + self.releases_unreported
            + self.releases_not_held
            + self.releases_refused
            + self.releases_given_up
    }

    /// The media records counted, written and dropped by every reason. With
    /// a sink given, each release counted hands one record, so this equals
    /// [`releases`](Self::releases) once no record is in the buffer or in
    /// the sink's hands, and always after a planned exit's flush.
    pub fn records(&self) -> u64 {
        self.records_written
            + self.records_dropped_full
            + self.records_dropped_refused
            + self.records_dropped_exit
    }
}

/// Why a new call's opening is refused, one count of [`RelayCounts`] each.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OpeningRefused {
    QueueFull,
    QueueBehind,
    BreakerOpen,
    Unanswered,
    BudgetSpent,
    ByRelay,
}

impl OpeningRefused {
    /// The reason's name in the relay's log line.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::QueueFull => "queue_full",
            Self::QueueBehind => "queue_behind",
            Self::BreakerOpen => "breaker_open",
            Self::Unanswered => "unanswered",
            Self::BudgetSpent => "budget_spent",
            Self::ByRelay => "refused_by_relay",
        }
    }
}

impl From<Refusal> for OpeningRefused {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Full => Self::QueueFull,
            Refusal::Behind => Self::QueueBehind,
        }
    }
}

/// What a worker's relay command queue holds now.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RelayBacklog {
    /// Commands queued, not in flight.
    pub waiting: usize,
    /// Commands in flight, those given up at an exit while their send runs
    /// included.
    pub in_flight: usize,
    /// Openings missed and still awaited for their late answer.
    pub late_opens: usize,
    /// How long the waiting command that could be sent first has waited
    /// for a place in the pool: from its hand-over or the end of its own
    /// name's backoff, whichever is later; zero with none.
    pub oldest_wait: Duration,
}

/// The worker's queue of relay commands. See the module doc.
pub(crate) struct CommandQueue {
    port: Arc<dyn AnchorPort>,
    bounds: RelayBounds,
    state: Mutex<State>,
    wake: Notify,
    /// Woken each time nothing is left to flush.
    settled: Notify,
    /// Woken each time a send ends.
    ended: Notify,
    /// Moved on each time the late openings awaited are given up.
    abandoned: watch::Sender<u64>,
    /// The episodes of refused openings, keyed by the relay pair, each
    /// reason a counter: a rising line, summaries, and the totals once the
    /// pair grants again and stays quiet.
    refusals: Arc<observe::WaveSet>,
    /// Where a session found gone, or told silent, is posted.
    gone: GonePost,
    /// Where the media record of each release settled goes, when the host
    /// keeps them.
    records: Option<Recorder>,
    /// [`RelayCounts::restarts`], the media record writer's among them.
    restarts: Arc<AtomicU64>,
    /// Set by a test: the dispatcher panics at its next turn.
    #[cfg(test)]
    dispatch_panics: std::sync::atomic::AtomicBool,
}

impl CommandQueue {
    /// An empty queue sending through `port` under `bounds`, valid
    /// ([`RelayBounds::validate`]), posting each session found gone to
    /// `gone`. Nothing is sent until [`run`](Self::run) is spawned.
    #[cfg(test)]
    pub(crate) fn new(
        port: Arc<dyn AnchorPort>,
        bounds: &RelayBounds,
        gone: GonePost,
    ) -> Arc<Self> {
        Self::recording(port, bounds, gone, None)
    }

    /// [`new`](Self::new), the media record of each release it settles
    /// handed to `records` when given.
    pub(crate) fn recording(
        port: Arc<dyn AnchorPort>,
        bounds: &RelayBounds,
        gone: GonePost,
        records: Option<Recorder>,
    ) -> Arc<Self> {
        Arc::new(Self {
            port,
            bounds: *bounds,
            state: Mutex::new(State::default()),
            wake: Notify::new(),
            settled: Notify::new(),
            ended: Notify::new(),
            abandoned: watch::Sender::new(0),
            refusals: crate::lifecycle::backend_waves("media-relay"),
            gone,
            restarts: records.as_ref().map(Recorder::restarts).unwrap_or_default(),
            records,
            #[cfg(test)]
            dispatch_panics: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// The dispatcher panics once a test set `dispatch_panics`.
    #[cfg(test)]
    fn panic_when_asked(&self) {
        let asked = self.dispatch_panics.swap(false, std::sync::atomic::Ordering::SeqCst);
        assert!(!asked, "the dispatcher panics at the test's say");
    }

    /// The queue's state. Every transition keeps its indices in step before
    /// it can panic, so a poisoned lock is taken as it is.
    fn lock(&self) -> MutexGuard<'_, State> {
        crate::poison::locked(&self.state, crate::poison::ANCHOR_COMMANDS)
    }

    /// Queue `command` and return at once (see the module doc).
    pub(crate) fn push(&self, command: AnchorCommand) {
        let mut state = self.lock();
        if state.stopped {
            return;
        }
        state.push(command, Instant::now());
        drop(state);
        self.wake.notify_one();
    }

    /// Queue `release` even where its session's release is in flight, which
    /// the relay may have applied already: it leaves once that one settles.
    /// One queued and not sent is that release.
    pub(crate) fn release_again(&self, release: AnchorCommand) {
        let mut state = self.lock();
        if state.stopped {
            return;
        }
        state.release_again(release, Instant::now());
        drop(state);
        self.wake.notify_one();
    }

    /// Hold the commands of the session `name`, dropping what is queued for it,
    /// until the guard goes.
    pub(crate) fn hold(self: &Arc<Self>, name: &str) -> Hold {
        self.lock().hold(name);
        Hold { queue: self.clone(), name: Arc::from(name) }
    }

    /// A description received on `side` was refused for its media keys.
    pub(crate) fn count_keys_refused(&self, side: AnchorSideId, why: KeysRefused) {
        self.lock().counts.keys_refused.add(side, why);
    }

    /// The renewal of a side's keys owed for `cause` settled, `granted` or not.
    pub(crate) fn count_renewal(&self, cause: RenewalCause, granted: bool) {
        let counts = &mut self.lock().counts;
        let count =
            if granted { &mut counts.renewals_granted } else { &mut counts.renewals_refused };
        count.add(cause);
    }

    /// Whether a new opening may be tried now; a refusal is counted and
    /// logged ([`refused`](Self::refused)).
    pub(crate) fn admit(&self) -> Result<(), Refusal> {
        let admitted = self.lock().admit(Instant::now(), &self.bounds);
        if let Err(refusal) = admitted {
            self.refused(refusal.into());
        }
        admitted
    }

    /// A new call's opening refused for `why`: counted, and recorded in the
    /// relay pair's episode of refusals (`backend degraded`, backend
    /// `media-relay`, its target the pair).
    pub(crate) fn refused(&self, why: OpeningRefused) {
        self.lock().count_refused(why);
        self.refusals.record(self.port.pair(), why.label(), 1);
    }

    /// A new call's opening granted: counted, and an episode of refusals
    /// the relay pair is in ends once it stays quiet.
    pub(crate) fn granted(&self) {
        self.lock().counts.sessions_opened += 1;
        if self.refusals.is_active() {
            self.refusals.recovered(self.port.pair());
        }
    }

    /// An opening missed, of the session `name`, is awaited for its late
    /// answer until the guard drops, or until it is abandoned at an exit,
    /// where it is given up and recorded by `name`, or at a crash.
    pub(crate) fn late_open(self: &Arc<Self>, name: &str) -> LateOpen {
        let name: Arc<str> = Arc::from(name);
        let mut state = self.lock();
        state.await_late(name.clone());
        let abandoned = self.abandoned.subscribe();
        let generation = *abandoned.borrow();
        drop(state);
        LateOpen { queue: self.clone(), name, generation, abandoned }
    }

    /// The bound on an opening's wait for its late answer.
    pub(crate) fn retry(&self) -> Duration {
        self.bounds.retry
    }

    /// The commands queued and in flight.
    #[cfg(test)]
    pub(crate) fn commands(&self) -> usize {
        self.lock().commands()
    }

    /// What a flush still waits for: the commands queued and in flight, and
    /// the openings awaited for their late answer; none once stopped.
    pub(crate) fn unsent(&self) -> usize {
        self.lock().unsent()
    }

    /// What the queue and its record buffer counted so far.
    pub(crate) fn counts(&self) -> RelayCounts {
        let restarts = self.restarts.load(Ordering::Relaxed);
        let counts = RelayCounts { restarts, ..self.lock().counts };
        let Some(records) = self.records.as_ref().map(Recorder::counts) else { return counts };
        RelayCounts {
            records_written: records.written,
            records_dropped_full: records.dropped_full,
            records_dropped_refused: records.dropped_refused,
            records_dropped_exit: records.dropped_exit,
            ..counts
        }
    }

    /// [`RelayCounts::restarts`], read past the queue's own life.
    pub(crate) fn restarts(&self) -> Arc<AtomicU64> {
        self.restarts.clone()
    }

    fn count_restart(&self) {
        self.restarts.fetch_add(1, Ordering::Relaxed);
    }

    /// Wait until every media record handed is written or dropped, or until
    /// `deadline`; at once when the host keeps none.
    pub(crate) async fn settle_records(&self, deadline: Instant) {
        if let Some(records) = &self.records {
            records.settle(deadline).await;
        }
    }

    /// A session found gone, learnt from `source`, came to `outcome`.
    pub(crate) fn count_gone(&self, source: GoneSource, outcome: GoneOutcome) {
        self.lock().counts.sessions_gone.add(source, outcome);
    }

    /// The session `session` is gone, learnt from `source`: its event is
    /// posted to the worker's calls; a name that is no call's incarnation
    /// reaches no call and is counted so.
    pub(crate) fn post_gone(&self, session: &str, source: GoneSource) {
        match super::gone::session_gone(session, source) {
            Some(event) => (self.gone)(event),
            None => self.count_gone(source, GoneOutcome::NoCall),
        }
    }

    /// The session `session`, which the relay holds, is silent: its event is
    /// posted to the worker's calls; a name that is no call's incarnation is
    /// dropped.
    pub(crate) fn post_silent(&self, session: &str) {
        if let Some(event) = super::silent::session_silent(session) {
            (self.gone)(event);
        }
    }

    /// The worker's notice drain panicked: counted, logged, started again.
    pub(crate) fn notice_reader_restarted(&self) {
        self.count_restart();
        tracing::error!("relay notice drain panicked; restarting it");
    }

    /// What the queue holds now.
    pub(crate) fn backlog(&self) -> RelayBacklog {
        self.lock().backlog(Instant::now())
    }

    /// The worker crashed: the queue is lost as it stands, a flush returns
    /// at once, and every opening awaited for its late answer is dropped.
    pub(crate) fn stop(&self) {
        let mut state = self.lock();
        state.stopped = true;
        state.late_opens.clear();
        self.abandoned.send_modify(|generation| *generation += 1);
        drop(state);
        self.settled.notify_waiters();
    }

    /// A planned exit's last send: every backoff is cleared, and the flush
    /// returns once nothing is left to send or await, or `within` has
    /// passed; what is left then, the commands in flight and the late
    /// openings included, is given up, counted and logged, and a name whose
    /// send was in flight sends nothing more until it settles. A stopped
    /// queue has nothing to flush.
    pub(crate) async fn flush(&self, within: Duration) -> ReleaseFlush {
        let start = Instant::now();
        let deadline = sip_clock::deadline::after(start, within);
        let queued = {
            let mut state = self.lock();
            if state.stopped {
                return ReleaseFlush::default();
            }
            state.clear_backoff(start);
            state.unsent()
        };
        self.wake.notify_one();
        loop {
            let settled = self.settled.notified();
            tokio::pin!(settled);
            settled.as_mut().enable();
            let (unsent, stopped) = {
                let state = self.lock();
                (state.unsent(), state.stopped)
            };
            if stopped {
                return ReleaseFlush::default();
            }
            if unsent == 0 {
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

    /// Give up everything queued, in flight and awaited, counted, logged
    /// and each release recorded; how many.
    fn give_up_all(&self) -> usize {
        let mut state = self.lock();
        let given_up = state.give_up_all();
        let releases = state.take_given_up();
        self.abandoned.send_modify(|generation| *generation += 1);
        drop(state);
        self.record_given_up(releases);
        if given_up > 0 {
            tracing::warn!(
                given_up,
                "relay commands given up at exit; the reconciliation and the relay's timeouts \
                 take them"
            );
        }
        self.settled.notify_waiters();
        given_up
    }

    /// Hand the record of `release`, ended `end` with `report`, to the record
    /// buffer, when the host keeps records.
    fn record(&self, release: &Release, end: SessionEnd, report: SessionReport) {
        if let Some(records) = &self.records {
            records.record(release, end, report);
        }
    }

    /// Tell the port of each release `names` gives up, and hand its record to
    /// the record buffer, given up now.
    fn record_given_up(&self, names: Vec<Arc<str>>) {
        for name in names {
            self.port.release_given_up(&name);
            self.record(&Release::new(&*name), SessionEnd::GivenUp, SessionReport::default());
        }
    }

    /// Wake the flush once nothing is left to send or await.
    fn settled_if_empty(&self, state: &State) {
        if state.unsent() == 0 {
            self.settled.notify_waiters();
        }
    }
}

/// The commands of one session held: while it stands none leaves, one
/// handed over, its release included, waiting for it to go.
pub(crate) struct Hold {
    queue: Arc<CommandQueue>,
    name: Arc<str>,
}

impl Hold {
    /// Resolves once no command of the session is in flight.
    pub(crate) async fn quiet(&self) {
        loop {
            let ended = self.queue.ended.notified();
            tokio::pin!(ended);
            ended.as_mut().enable();
            if !self.queue.lock().is_sending(&self.name) {
                return;
            }
            ended.await;
        }
    }
}

impl Drop for Hold {
    fn drop(&mut self) {
        self.queue.lock().let_go(&self.name);
        self.queue.wake.notify_one();
    }
}

/// An opening missed and still awaited for its late answer: it counts
/// toward the queue's cap and its flush until dropped, or until the queue
/// abandons it.
pub(crate) struct LateOpen {
    queue: Arc<CommandQueue>,
    name: Arc<str>,
    generation: u64,
    abandoned: watch::Receiver<u64>,
}

impl LateOpen {
    /// The queue the late answer's release goes to.
    pub(crate) fn queue(&self) -> &CommandQueue {
        &self.queue
    }

    /// Whether a release of its session was handed over, since it is awaited
    /// or before and not settled then.
    pub(crate) fn is_released(&self) -> bool {
        self.queue.lock().is_released(&self.name)
    }

    /// The relay answered nothing for as long as it is awaited: counted, and
    /// logged by its session's name.
    pub(crate) fn given_up(&self) {
        self.queue.lock().counts.openings_given_up += 1;
        tracing::warn!(
            session = %self.name,
            "an opening or a renewal given up, the relay not answering it; a session the relay \
             makes of it once its call has released it ends by the relay's timeouts"
        );
    }

    /// Resolves once the queue gives this opening up: at a planned exit's
    /// bound, or at a crash.
    pub(crate) async fn abandoned(&mut self) {
        let generation = self.generation;
        let _ = self.abandoned.wait_for(|now| *now != generation).await;
    }
}

impl Drop for LateOpen {
    fn drop(&mut self) {
        let mut state = self.queue.lock();
        if *self.queue.abandoned.borrow() == self.generation {
            let mut removed = false;
            state.late_opens.retain(|late| {
                let kept = removed || late.name != self.name;
                removed |= !kept;
                kept
            });
        }
        self.queue.settled_if_empty(&state);
    }
}

/// The failure of a send not answered within its bound.
fn unanswered() -> Unreachable {
    Unreachable("the relay did not answer within the bound".to_string())
}

#[cfg(test)]
mod tests;
