//! [`RefreshBatch`] — the worker's batch of limiter refreshes.
//!
//! A counted call's `LimiterRefresh` timer marks the call's key due here and
//! the call's turn goes on: no call waits on a refresh. One sender
//! ([`RefreshBatch::run`]) sends, one tick after a key fell due (the
//! configured tick, shortened to fit the lease: [`LimiterLease`]), every key
//! due, [`RefreshBatchConfig::max`] keys and a bounded body per request, one
//! request at a time, under the client's refresh budget, each carrying the set
//! its call last learnt it holds. Each call's answer that changes or concerns
//! the call ([`RefreshAnswered`]: every outcome but `Extended`, and an
//! `Extended` one stating another set than the one sent) is handed back to the
//! call, which applies it on its own turn.
//!
//! A key marked again while due keeps its place and its expiry, and takes the
//! latest held set, unless that mark carries none: a set the batch holds for
//! the key, waiting or in flight, is never replaced by an empty one. A
//! request with no usable answer puts its keys back: they wait behind the
//! others and leave in smaller requests, behind a backoff of a tick or more
//! (`limiter::send_order`). The limiter is one endpoint, so the backoff is the
//! batch's, not the entry's. A call it refuses alone is given up after a few
//! tries. Bounds: an entry due for one lease from its first mark is given up
//! (the call's own refresh marks it again every period), the lease being the
//! limiter's as the worker last learnt it ([`LimiterLease`]); a mark onto a
//! full batch gives up the oldest entry waiting, and the release of a call
//! forgets its entry, so an ended call's set is never refreshed after its
//! release was queued; each is counted. An entry is a key, its call and its
//! held set. The batch is not replicated: a worker that dies loses it, a call a
//! peer materialises marks itself, and the peer that reads the worker gone
//! marks its other calls with no set (`router::survivor_refresh`): such a
//! refresh only extends, and its answer is handed to no call.
//!
//! `RefreshBatch::hold` and `RefreshBatch::resume` are the seam the
//! worker's circuit breaker drives: while held nothing is sent, entries are
//! still given up at their deadline (the sender wakes on it and on each change
//! of the lease), and a resume sends every key due at once, whatever the
//! backoff.
//! The sender is supervised: one that panics is restarted with the batch
//! intact, and counted.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::Instant;

use crate::config::B2buaConfig;
use crate::limiter::body_bytes::refresh_bytes;
use crate::limiter::lease::LimiterLease;
use crate::limiter::release_queue::lease_changed;
use crate::limiter::send_order::{Next, SendOrder};
use crate::limiter::{
    CallLimiter, LimiterHeld, RefreshAnswer, RefreshCall, RefreshOutcome, RefreshReply,
};
use crate::metrics::{B2buaMetrics, LimiterTask, RefreshGiveUp};
use b2bua_sdk::event::CallEvent;
use shared_loop::AbortOnDrop;

/// The batch's pace and bounds.
#[derive(Clone)]
pub struct RefreshBatchConfig {
    /// How long the batch collects after a key fell due before it sends,
    /// under a lease it fits.
    pub tick: Duration,
    /// Most keys one request carries.
    pub max: usize,
    /// How long an entry is worth sending after its first mark: the
    /// limiter's lease as last learnt.
    pub lease: Arc<LimiterLease>,
    /// Most entries the batch holds, the request in flight included.
    pub cap: usize,
}

impl RefreshBatchConfig {
    /// The pace and bounds `config` states: its tick and batch size, and
    /// the release queue's cap; and the worker's learnt `lease`.
    pub(crate) fn from_config(config: &B2buaConfig, lease: Arc<LimiterLease>) -> Self {
        Self {
            tick: Duration::from_millis(config.limiter_refresh_batch_ms.max(1)),
            max: config.limiter_refresh_batch_max.max(1),
            lease,
            cap: config.limiter_release_queue_cap.max(1),
        }
    }
}

/// One call's refresh answer, handed back to the call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefreshAnswered {
    /// The call the refresh was marked for.
    pub(crate) call_ref: String,
    /// The limiter key refreshed.
    pub(crate) key: String,
    /// The limiter's answer for the key.
    pub(crate) outcome: RefreshOutcome,
    /// The set the limiter stated it holds for the key (`None` when
    /// released).
    pub(crate) held: Option<LimiterHeld>,
}

impl RefreshAnswered {
    /// The internal-event topic an answer rides to its call.
    pub(crate) const TOPIC: &'static str = "limiter-refresh";

    /// The internal event that carries this answer to its call.
    pub(crate) fn into_event(self) -> CallEvent {
        CallEvent::InternalEvent {
            call_ref: self.call_ref,
            topic: Self::TOPIC.to_string(),
            outcome: outcome_label(self.outcome).to_string(),
            incarnation: Some(self.key.clone()),
            payload: serde_json::json!({ "key": self.key, "held": self.held }),
            body: Vec::new(),
        }
    }

    /// The answer `event` carries, if it is one.
    pub(crate) fn of(event: &CallEvent) -> Option<Self> {
        let CallEvent::InternalEvent { call_ref, topic, outcome, payload, .. } = event else {
            return None;
        };
        if topic != Self::TOPIC {
            return None;
        }
        let outcome = match outcome.as_str() {
            "extended" => RefreshOutcome::Extended,
            "reregistered" => RefreshOutcome::Reregistered,
            "released" => RefreshOutcome::Released,
            "dropped" => RefreshOutcome::Dropped,
            _ => return None,
        };
        Some(Self {
            call_ref: call_ref.clone(),
            key: payload.get("key")?.as_str()?.to_string(),
            outcome,
            held: serde_json::from_value(payload.get("held")?.clone()).ok()?,
        })
    }
}

/// The metric and event label of `outcome`.
pub(crate) const fn outcome_label(outcome: RefreshOutcome) -> &'static str {
    match outcome {
        RefreshOutcome::Extended => "extended",
        RefreshOutcome::Reregistered => "reregistered",
        RefreshOutcome::Released => "released",
        RefreshOutcome::Dropped => "dropped",
    }
}

/// Where the batch hands each [`RefreshAnswered`].
type AnswerSink = Box<dyn Fn(RefreshAnswered) + Send + Sync>;

/// One key due.
struct Entry {
    call_ref: String,
    held: LimiterHeld,
    /// The mark that placed the entry: its tie-break in [`Due::order`].
    seq: u64,
    /// The key's first mark: one lease later the entry is given up.
    first_marked_at: Instant,
}

impl Entry {
    /// The entry's place in [`Due::order`].
    fn place(&self) -> Place {
        (self.first_marked_at, self.seq)
    }
}

/// A key's first mark, then the mark that placed its entry.
type Place = (Instant, u64);

struct Due {
    by_key: HashMap<String, Entry>,
    /// Keys by first mark, then by mark: the first expires first, and is the
    /// oldest.
    order: BTreeMap<Place, String>,
    /// What the next request carries.
    sends: SendOrder<Place>,
    next_seq: u64,
    /// The entries of the request in flight, by key. A failed request puts
    /// back those still here; a forget removes its key from here too.
    in_flight: HashMap<String, Entry>,
    /// A breaker holds the batch: nothing is sent.
    held: bool,
    /// The batch resumed, or its sender restarted: the next round leaves
    /// without waiting.
    send_now: bool,
}

impl Due {
    /// Nothing due, requests of at most `max` keys.
    fn new(max: usize) -> Self {
        Self {
            by_key: HashMap::new(),
            order: BTreeMap::new(),
            sends: SendOrder::new(max),
            next_seq: 0,
            in_flight: HashMap::new(),
            held: false,
            send_now: false,
        }
    }

    fn len(&self) -> usize {
        self.by_key.len() + self.in_flight.len()
    }

    /// Whether `key` waits, or is in flight, with a non-empty set.
    fn carries_a_set(&self, key: &str) -> bool {
        [self.by_key.get(key), self.in_flight.get(key)]
            .into_iter()
            .flatten()
            .any(|entry| !entry.held.entries.is_empty())
    }

    /// Hold `entry` under `key` at its own place.
    fn insert(&mut self, key: String, entry: Entry) {
        self.order.insert(entry.place(), key.clone());
        self.by_key.insert(key, entry);
    }
}

/// The worker's batch of limiter refreshes. See the module doc.
pub struct RefreshBatch {
    limiter: Arc<dyn CallLimiter>,
    config: RefreshBatchConfig,
    metrics: B2buaMetrics,
    answers: AnswerSink,
    due: Mutex<Due>,
    /// Wakes the sender: a key fell due, or the batch resumed.
    wake: Notify,
    /// Ends the sender's tick: the batch resumed.
    resumed: Notify,
}

impl RefreshBatch {
    /// An empty batch sending through `limiter` and handing every answer
    /// to `answers`. Nothing is sent until [`run`](Self::run) is spawned.
    pub fn new(
        limiter: Arc<dyn CallLimiter>,
        config: RefreshBatchConfig,
        metrics: B2buaMetrics,
        answers: impl Fn(RefreshAnswered) + Send + Sync + 'static,
    ) -> Arc<Self> {
        let due = Mutex::new(Due::new(config.max));
        Arc::new(Self {
            limiter,
            config,
            metrics,
            answers: Box::new(answers),
            due,
            wake: Notify::new(),
            resumed: Notify::new(),
        })
    }

    /// Every step leaves the state whole: a poisoned lock is taken as it is.
    fn lock(&self) -> MutexGuard<'_, Due> {
        crate::poison::locked(&self.due, crate::poison::LIMITER_REFRESH_DUE)
    }

    /// Mark the refresh of `key`, the limiter key of `call_ref`, due with
    /// the set `held` the call last learnt it holds, and return at once. A
    /// mark carrying no set changes nothing while the batch holds the key,
    /// waiting or in flight, with a set.
    pub(crate) fn mark(&self, key: &str, call_ref: &str, held: &LimiterHeld) {
        let now = Instant::now();
        let mut due = self.lock();
        self.expire(&mut due, now);
        if held.entries.is_empty() && due.carries_a_set(key) {
            return;
        }
        if let Some(entry) = due.by_key.get_mut(key) {
            entry.call_ref = call_ref.to_string();
            entry.held = held.clone();
            return;
        }
        while due.len() >= self.config.cap {
            let Some((place, oldest)) = due.order.pop_first() else {
                // Every entry is in flight: this mark is the one given up.
                self.metrics.limiter().count_refresh_given_up(RefreshGiveUp::Cap);
                return;
            };
            due.sends.remove(&place);
            due.by_key.remove(&oldest);
            self.metrics.limiter().count_refresh_given_up(RefreshGiveUp::Cap);
        }
        let seq = due.next_seq;
        due.next_seq += 1;
        // A key in flight keeps its first mark.
        let first_marked_at = due.in_flight.get(key).map_or(now, |e| e.first_marked_at);
        let entry =
            Entry { call_ref: call_ref.to_string(), held: held.clone(), seq, first_marked_at };
        due.sends.add(entry.place());
        due.insert(key.to_string(), entry);
        self.publish(&due);
        drop(due);
        self.wake.notify_one();
    }

    /// Forget the refresh of `key`: its call's release was queued. A request
    /// in flight carrying it is not recalled, and a failed one does not put
    /// it back.
    pub(crate) fn forget(&self, key: &str) {
        let mut due = self.lock();
        let waiting = due.by_key.remove(key);
        if let Some(entry) = &waiting {
            due.order.remove(&entry.place());
            due.sends.remove(&entry.place());
        }
        let in_flight = due.in_flight.remove(key);
        if waiting.is_some() || in_flight.is_some() {
            self.metrics.limiter().count_refresh_given_up(RefreshGiveUp::Released);
            self.publish(&due);
        }
    }

    /// Keys due and not given up, the request in flight included.
    pub(crate) fn due(&self) -> usize {
        let mut due = self.lock();
        self.expire(&mut due, Instant::now());
        due.len()
    }

    /// Stop sending (a breaker opened): entries wait, and still expire.
    pub(crate) fn hold(&self) {
        self.lock().held = true;
    }

    /// Send again (a breaker closed): every key due leaves at once, whatever
    /// the backoff. A resume during a round, which sends every key due anyway,
    /// lets the next round leave at once too.
    pub(crate) fn resume(&self) {
        {
            let mut due = self.lock();
            due.held = false;
            due.send_now = true;
            let Due { order, sends, .. } = &mut *due;
            sends.limiter_is_back(|place| order.contains_key(place));
        }
        self.wake.notify_one();
        self.resumed.notify_one();
    }

    /// The supervised sender, until the task is aborted with the worker. A
    /// sender that panics is logged, counted and started again; what it was
    /// sending is put back, as behind no answer, and the other keys due leave at
    /// once.
    pub async fn run(self: Arc<Self>) {
        loop {
            let mut sender = AbortOnDrop(observe::spawn_keeping_node(self.clone().send()));
            match (&mut sender.0).await {
                Err(e) if e.is_panic() => {
                    self.unanswered();
                    self.lock().send_now = true;
                    self.metrics.limiter().count_task_restart(LimiterTask::RefreshSender);
                    tracing::error!(
                        due = self.due(),
                        "limiter refresh sender panicked; restarting it"
                    );
                }
                _ => return,
            }
        }
    }

    /// Wait for a key that may leave (a mark, a resume, the end of a backoff; a
    /// change of the lease moves the first entry's deadline), collect for one
    /// tick (cut short by a resume, and none behind a backoff), then send every
    /// key that may leave; a request with no usable answer backs off, and its
    /// keys wait for a later round ([`SendOrder`]). A refused request's keys go
    /// again in the same round, but a key refused alone.
    async fn send(self: Arc<Self>) {
        let mut lease = self.config.lease.changes();
        loop {
            while let Some(until) = self.unsendable() {
                tokio::select! {
                    _ = self.wake.notified() => {}
                    _ = sleep_until(until) => {}
                    _ = lease_changed(&mut lease) => {}
                }
            }
            self.wait_round().await;
            self.lock().send_now = false;
            while let Some(calls) = self.take() {
                match self.limiter.refresh(&calls).await {
                    RefreshAnswer::Answered(replies) => self.settle(&calls, replies),
                    RefreshAnswer::Unavailable => self.unanswered(),
                    RefreshAnswer::Refused => self.refused(),
                }
            }
        }
    }

    /// Wait one tick, or not at all behind a backoff that ended, or less when
    /// the batch resumes.
    async fn wait_round(&self) {
        let tick = sip_clock::deadline::from_now(self.tick());
        let until = match self.lock().sends.next() {
            Next::At(ended) => ended,
            Next::Now | Next::Never => tick,
        };
        let resumed = async {
            while !self.lock().send_now {
                self.resumed.notified().await;
            }
        };
        tokio::select! {
            _ = tokio::time::sleep_until(until) => {}
            _ = resumed => {}
        }
    }

    /// The request in flight got no answer: its keys wait behind a backoff, a
    /// tick at least.
    fn unanswered(&self) {
        let tick = self.tick();
        let mut due = self.lock();
        due.sends.unanswered(tick);
        self.put_back(&mut due);
    }

    /// The limiter refused the request in flight: its keys wait again, but one
    /// it refuses alone for the last time, given up.
    fn refused(&self) {
        let tick = self.tick();
        let mut due = self.lock();
        if due.sends.refused(tick).is_some() {
            self.give_up_refused(&mut due);
        } else {
            self.put_back(&mut due);
        }
    }

    /// Give up the request in flight, a key the limiter refuses alone.
    fn give_up_refused(&self, due: &mut Due) {
        for _ in std::mem::take(&mut due.in_flight) {
            self.metrics.limiter().count_refresh_given_up(RefreshGiveUp::Refused);
            tracing::warn!("the limiter refuses this call's refresh; it is given up");
        }
        self.publish(due);
    }

    /// The tick under the current lease.
    fn tick(&self) -> Duration {
        self.config.lease.refresh_tick(self.config.tick)
    }

    /// `None` when a key may leave now; else until when none does, without a
    /// wake: the end of a backoff, unless the batch is held, or the first
    /// entry's deadline, forever without one.
    fn unsendable(&self) -> Option<Option<Instant>> {
        let mut due = self.lock();
        let now = Instant::now();
        self.expire(&mut due, now);
        let kept = self.config.lease.current();
        let deadline = due.order.first_key_value().map(|((marked, _), _)| *marked + kept);
        if due.held {
            return Some(deadline);
        }
        match due.sends.next() {
            Next::Now => None,
            Next::At(at) if at <= now => None,
            Next::At(at) => Some(Some(deadline.map_or(at, |deadline| at.min(deadline)))),
            Next::Never => Some(deadline),
        }
    }

    /// The keys one request carries ([`SendOrder`]), moved in flight; `None`
    /// when none may leave or the batch is held.
    fn take(&self) -> Option<Vec<RefreshCall>> {
        let mut due = self.lock();
        self.expire(&mut due, Instant::now());
        if due.held {
            return None;
        }
        let Due { by_key, order, sends, in_flight, .. } = &mut *due;
        let places = sends.take(|place| {
            let key = order.get(place)?;
            by_key.get(key).map(|entry| refresh_bytes(key, &entry.held))
        })?;
        let mut calls = Vec::with_capacity(places.len());
        for place in places {
            let Some(key) = order.remove(&place) else { continue };
            let Some(entry) = by_key.remove(&key) else { continue };
            calls.push(RefreshCall { key: key.clone(), held: entry.held.clone() });
            in_flight.insert(key, entry);
        }
        Some(calls)
    }

    /// Apply an answered request: every key leaves the batch, each answer is
    /// counted, and each one that is not `Extended`, or states another set
    /// than the one the refresh carried, is handed to its call, unless the
    /// refresh carried no set: a survivor's keep-alive of a call not resident
    /// here.
    fn settle(&self, calls: &[RefreshCall], replies: Vec<RefreshReply>) {
        debug_assert_eq!(calls.len(), replies.len(), "one reply per call");
        let mut handed = Vec::new();
        {
            let mut due = self.lock();
            due.sends.answered();
            for (call, RefreshReply { outcome, held }) in calls.iter().zip(replies) {
                let entry = due.in_flight.remove(&call.key);
                self.metrics.limiter().count_refresh_answer(outcome);
                if call.held.entries.is_empty()
                    || (outcome == RefreshOutcome::Extended && held.as_ref() == Some(&call.held))
                {
                    continue;
                }
                // A forgotten key's call ended: nothing to hand back.
                if let Some(entry) = entry {
                    handed.push(RefreshAnswered {
                        call_ref: entry.call_ref,
                        key: call.key.clone(),
                        outcome,
                        held,
                    });
                }
            }
            due.in_flight.clear();
            self.publish(&due);
        }
        for answer in handed {
            (self.answers)(answer);
        }
    }

    /// Put the request in flight back: each key not forgotten waits at its
    /// own place, unless the call marked it again meanwhile. Under the lock the
    /// failure was told to [`SendOrder`] in: a resume between the two would find
    /// the keys nowhere.
    fn put_back(&self, due: &mut Due) {
        let in_flight = std::mem::take(&mut due.in_flight);
        let mut kept = 0;
        for (key, entry) in in_flight {
            if due.by_key.contains_key(&key) {
                continue;
            }
            due.insert(key, entry);
            kept += 1;
        }
        self.metrics.limiter().count_refresh_retries(kept);
        self.publish(due);
    }

    /// Give up every entry due for one lease.
    fn expire(&self, due: &mut Due, now: Instant) {
        let kept = self.config.lease.current();
        let mut expired = false;
        while let Some(first) = due.order.first_entry() {
            if first.key().0 + kept > now {
                break;
            }
            let (place, key) = first.remove_entry();
            due.sends.remove(&place);
            if due.by_key.remove(&key).is_some() {
                self.metrics.limiter().count_refresh_given_up(RefreshGiveUp::LeaseExpired);
                expired = true;
            }
        }
        if expired {
            self.publish(due);
        }
    }

    fn publish(&self, due: &Due) {
        self.metrics.limiter().set_refresh_due(due.len() as u64);
    }
}

/// Sleep until `deadline`; never without one.
async fn sleep_until(deadline: Option<Instant>) {
    match deadline {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod resumed_tests;
#[cfg(test)]
mod tests;
