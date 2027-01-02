//! The per-call outbox (ADR-0055 §3): every effect a call's turns send off the
//! node (its SIP, its requests to outside services, its limiter releases, the
//! transactions it relinquishes) leaves through it, in the order the turns
//! queued it: a later entry never overtakes an earlier one. The replication
//! sync level decides only when an entry is released: under `off` at once,
//! under `applied` once the call's backup applied the write that records it,
//! or once the cap counted from the entry's own enqueue expired, whichever
//! comes first. An entry of a call with no live, bootstrapped backup waits for
//! nothing. The cap counts the node's running time (ADR-0045 item 11), and an
//! entry of a call the thaw fence holds waits for it before it leaves, behind
//! the entries before it, and a turn's entry sends none of its SIP, relay
//! statements, limiter releases or outside requests once the call's backup
//! wrote the call since it was queued (item 12), nor when a discharge by the backup releases it
//! ([`Released::Superseded`]). Under `applied` every release is counted by its reason
//! (`b2bua_repl_outbox_released_total`), and the wait of an entry queued
//! before its write was applied is timed per backup when its drainer sends it
//! after the report or the cap, never past the cap
//! (`b2bua_repl_round_trip_seconds`). No turn waits on the outbox: an entry that cannot leave at once is
//! sent by the call's drainer task, which a fence aborts with the worker's
//! in-flight turns. The entries of one call are queued under its per-call
//! lock.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tokio::sync::{watch, Notify};
use tokio::time::Instant;

use crate::dispatch::InFlight;
use crate::loop_waits;
use crate::metrics::B2buaMetrics;
use crate::poison::{locked, OUTBOX};
use crate::repl::{Changelog, Reach, SyncLevel, WritePath};
use crate::store::HoldTarget;
use crate::store::TurnGuard;
use crate::turn_probe::Released;

/// What an entry does once released, told why it was. An entry does not
/// panic: it runs what it sends under catches of its own and reports a panic
/// itself, so its drainer goes on to the entries behind it. It resolves to
/// `false` when it reported one.
pub(crate) type Effects =
    Box<dyn FnOnce(Released) -> Pin<Box<dyn Future<Output = bool> + Send>> + Send>;

/// How many entries are queued or being sent, published as it changes.
struct Depth {
    entries: AtomicUsize,
    metrics: B2buaMetrics,
}

impl Depth {
    /// Count an entry in; out once what is returned drops.
    fn count_in(self: &Arc<Self>) -> Counted {
        let depth = self.entries.fetch_add(1, Ordering::Relaxed) + 1;
        self.metrics.set_repl_outbox_depth(depth as u64);
        Counted(self.clone())
    }
}

/// One entry of the depth, held until it was sent, dropped or cut mid-way:
/// dropping it moves the count and nothing else.
struct Counted(Arc<Depth>);

impl Drop for Counted {
    fn drop(&mut self) {
        let depth = self.0.entries.fetch_sub(1, Ordering::Relaxed) - 1;
        self.0.metrics.set_repl_outbox_depth(depth as u64);
    }
}

/// The outboxes of the node's calls.
pub struct Outboxes {
    level: SyncLevel,
    cap: Duration,
    changelog: Option<Changelog>,
    metrics: B2buaMetrics,
    calls: Mutex<HashMap<String, Arc<CallOutbox>>>,
    depth: Arc<Depth>,
    /// The worker's in-flight tasks: a fence aborts the drainers with them.
    in_flight: InFlight,
    /// Holds a call's entries before they leave while it holds the call
    /// (ADR-0045 item 12).
    thaw: Option<crate::repl::ThawFence>,
    /// This node's running time, which the cap counts.
    awake: crate::repl::Awake,
}

/// One call's queued entries. It exists while the call has an entry that
/// could not leave at once, and its drainer runs while it exists.
struct CallOutbox {
    entries: Mutex<VecDeque<Entry>>,
    next_id: std::sync::atomic::AtomicU64,
    /// Held while an entry is sent, so a release taking the rest sends them
    /// after the one in flight.
    sending: tokio::sync::Mutex<()>,
    /// Wakes the drainer once a release took its head.
    kick: Notify,
    /// `true` once the outbox is empty and gone.
    done: watch::Sender<bool>,
}

/// How an entry's wait ended: why it leaves and, when its backup's report or
/// the cap ended the wait, how long it waited, never past the cap.
struct WaitEnd {
    released: Released,
    waited: Option<Duration>,
}

struct Entry {
    id: u64,
    wait: Option<HoldTarget>,
    /// The backup generation of the call's live copy when the entry was
    /// queued, on a node with a thaw fence that is the call's primary.
    read: Option<i64>,
    enqueued: Instant,
    /// Its wait is observed once it leaves: false when its write was applied
    /// before it was queued, so it waits for no report.
    timed: bool,
    /// It holds the non-2xx final of the caller's INVITE. It alone keeps an
    /// ended call's body at the backup: kept for any entry, each worker lost
    /// before the delete would leave the call a second CDR for nothing.
    refusal: bool,
    effects: Effects,
    counted: Counted,
}

impl Outboxes {
    /// The outboxes of a node writing on a write path into a change log
    /// (`wired`), their drainers tracked in `in_flight`; an unwired node
    /// (`None`) waits for nothing.
    pub fn new(
        wired: Option<(WritePath, Changelog)>,
        metrics: B2buaMetrics,
        in_flight: InFlight,
    ) -> Self {
        let (write_path, changelog) = match wired {
            Some((path, log)) => (path, Some(log)),
            None => (WritePath::default(), None),
        };
        Self {
            level: write_path.sync,
            cap: write_path.sync_cap,
            changelog,
            depth: Arc::new(Depth { entries: AtomicUsize::new(0), metrics: metrics.clone() }),
            metrics,
            calls: Mutex::default(),
            in_flight,
            thaw: None,
            awake: Default::default(),
        }
    }

    /// Count the cap in `awake`'s running time, and hold a call's entries
    /// while `fence` holds the call (builder-style; ADR-0045 items 11, 12).
    pub fn with_thaw_fence(
        mut self,
        fence: Option<crate::repl::ThawFence>,
        awake: crate::repl::Awake,
    ) -> Self {
        self.thaw = fence;
        self.awake = awake;
        self
    }

    /// Entries queued or being sent across every call.
    pub fn depth(&self) -> usize {
        self.depth.entries.load(Ordering::Relaxed)
    }

    /// Note that the entry `call_ref`'s turn just queued, unless it left
    /// already, holds the non-2xx final of the caller's INVITE.
    pub(super) fn note_refusal(&self, call_ref: &str) {
        if let Some(outbox) = self.calls().get(call_ref) {
            if let Some(entry) = outbox.entries().back_mut() {
                entry.refusal = true;
            }
        }
    }

    /// Whether an entry noted so still waits to leave.
    pub(super) fn holds_refusal(&self, call_ref: &str) -> bool {
        let calls = self.calls();
        calls.get(call_ref).is_some_and(|outbox| outbox.entries().iter().any(|e| e.refusal))
    }

    fn calls(&self) -> MutexGuard<'_, HashMap<String, Arc<CallOutbox>>> {
        locked(&self.calls, OUTBOX)
    }

    /// Queue `effects` of `call_ref`, waiting for `wait` (the backup applying
    /// the write that records them) under `applied`. They run here, before
    /// this returns, when the call has nothing queued and they wait for
    /// nothing; otherwise the call's drainer runs them in turn. `false` when
    /// they ran here and panicked.
    pub(crate) async fn push(
        self: &Arc<Self>,
        call_ref: &str,
        wait: Option<HoldTarget>,
        effects: Effects,
    ) -> bool {
        let wait = wait.filter(|_| self.level == SyncLevel::Applied);
        if self.thaw.as_ref().is_some_and(|fence| fence.holds_effects(call_ref)) {
            let timed = wait.as_ref().is_some_and(|target| !self.applied(target));
            self.queue(call_ref, wait, timed, effects);
            return true;
        }
        let ready = match &wait {
            None => Released::AtOnce,
            Some(target) if self.applied(target) => Released::Applied,
            Some(_) => {
                self.queue(call_ref, wait, true, effects);
                return true;
            }
        };
        // A call with entries queued keeps its order: this entry goes behind.
        let Err(effects) = self.queue_behind(call_ref, wait, effects) else { return true };
        let _counted = self.depth.count_in();
        self.count(ready);
        effects(ready).await
    }

    /// Queue `effects`, which wait for no report, behind `call_ref`'s queued
    /// entries, when it has any.
    fn queue_behind(
        &self,
        call_ref: &str,
        wait: Option<HoldTarget>,
        effects: Effects,
    ) -> Result<(), Effects> {
        let calls = self.calls();
        let Some(outbox) = calls.get(call_ref) else { return Err(effects) };
        outbox.queue(wait, self.backup_gen(call_ref), false, effects, self.depth.count_in());
        Ok(())
    }

    /// Queue `effects` on `call_ref`'s outbox, their wait observed when
    /// `timed`, starting its drainer when the outbox is new. An outbox in the
    /// map has its drainer running: the drainer leaves the map, under the
    /// lock held here, only once the outbox is empty.
    fn queue(
        self: &Arc<Self>,
        call_ref: &str,
        wait: Option<HoldTarget>,
        timed: bool,
        effects: Effects,
    ) {
        let mut calls = self.calls();
        let (outbox, created) = match calls.get(call_ref) {
            Some(outbox) => (outbox.clone(), false),
            None => {
                let outbox = Arc::new(CallOutbox::new());
                calls.insert(call_ref.to_string(), outbox.clone());
                (outbox, true)
            }
        };
        outbox.queue(wait, self.backup_gen(call_ref), timed, effects, self.depth.count_in());
        drop(calls);
        if created {
            let (outboxes, call_ref) = (self.clone(), call_ref.to_string());
            let drainer =
                observe::spawn_keeping_node(async move { outboxes.drain(call_ref, outbox).await });
            self.in_flight.track(drainer.abort_handle());
        }
    }

    /// Run now, in order, every entry `call_ref` still has queued, told
    /// `reason`: the call is released here, and its copy's write records them
    /// ([`Released::CallReleased`]), or its backup discharged it
    /// ([`Released::Superseded`]).
    pub(crate) async fn release(&self, call_ref: &str, reason: Released) {
        let Some(outbox) = self.calls().get(call_ref).cloned() else { return };
        loop_waits::entered(loop_waits::OUTBOX_SENDING, call_ref);
        let _sending = outbox.sending.lock().await;
        while let Some(Entry { effects, counted: _counted, .. }) = outbox.pop_front() {
            self.count(reason);
            effects(reason).await;
        }
        outbox.kick.notify_one();
    }

    /// The backup generation of `call_ref`'s live copy, read when an entry is
    /// queued, on a node with a thaw fence that is the call's primary.
    fn backup_gen(&self, call_ref: &str) -> Option<i64> {
        self.thaw.as_ref().and_then(|fence| fence.backup_gen(call_ref))
    }

    /// Resolves once the call `guard` holds has nothing queued: at most the cap
    /// after its last entry was queued.
    pub(crate) async fn drained(&self, guard: &TurnGuard) {
        let call_ref = guard.call_ref();
        loop_waits::entered(loop_waits::OUTBOX_DRAIN, call_ref);
        let Some(outbox) = self.calls().get(call_ref).cloned() else { return };
        let mut done = outbox.done.subscribe();
        let _ = done.wait_for(|done| *done).await;
    }

    /// Send `call_ref`'s entries in turn, each once released, until none is
    /// left; the outbox then goes, under the map lock a push queues under. A
    /// drainer a fence aborts takes its outbox with it, so no later entry
    /// queues behind a dead drainer.
    async fn drain(self: Arc<Self>, call_ref: String, outbox: Arc<CallOutbox>) {
        let _exit = DrainerExit { outboxes: &self, call_ref: &call_ref, outbox: &outbox };
        loop {
            let head = outbox.entries().front().map(|e| (e.id, e.wait.clone(), e.read, e.enqueued));
            let Some((id, wait, read, enqueued)) = head else {
                let calls = self.calls();
                if outbox.entries().is_empty() {
                    self.forget(calls, &call_ref, &outbox);
                    return;
                }
                continue;
            };
            let ended = match &wait {
                None => Some(WaitEnd { released: Released::AtOnce, waited: None }),
                Some(target) => self.wait(&call_ref, target, enqueued, &outbox.kick).await,
            };
            let Some(WaitEnd { mut released, waited }) = ended else { continue };
            if let Some(fence) = &self.thaw {
                released = past_the_fence(fence, &call_ref, read, released).await;
            }
            let _sending = outbox.sending.lock().await;
            let entry = {
                let mut entries = outbox.entries();
                match entries.front() {
                    Some(head) if head.id == id => entries.pop_front(),
                    _ => None,
                }
            };
            let Some(Entry { effects, timed, counted: _counted, .. }) = entry else { continue };
            self.count(released);
            if let (Some(target), Some(waited), true) = (&wait, waited, timed) {
                self.metrics.observe_repl_round_trip(&target.peer, waited);
            }
            effects(released).await;
        }
    }

    /// Remove `outbox` of `call_ref` from the map `calls` guards, dropping
    /// what it still holds, and mark it done.
    fn forget(
        &self,
        mut calls: MutexGuard<'_, HashMap<String, Arc<CallOutbox>>>,
        call_ref: &str,
        outbox: &Arc<CallOutbox>,
    ) {
        if calls.get(call_ref).is_some_and(|o| Arc::ptr_eq(o, outbox)) {
            calls.remove(call_ref);
        }
        outbox.entries().clear();
        outbox.done.send_replace(true);
    }

    /// Wait until the entry of `call_ref` queued at `enqueued` waiting for
    /// `target` is released; `None` when `kick` woke the drainer first. A
    /// later write of the call moves its change-log entry, and the wait goes
    /// on to that write, which records this entry too; the cap stays counted
    /// from this entry's enqueue.
    async fn wait(
        &self,
        call_ref: &str,
        target: &HoldTarget,
        enqueued: Instant,
        kick: &Notify,
    ) -> Option<WaitEnd> {
        let Some(log) = &self.changelog else {
            return Some(WaitEnd { released: Released::AtOnce, waited: None });
        };
        let capped = self.awake.ran_for(enqueued, self.cap);
        tokio::pin!(capped);
        let current = |at| {
            let now = log.position_of(&target.peer, target.partition, call_ref);
            now.map_or(at, |now| std::cmp::max(at, now))
        };
        let mut at = current(target.at);
        loop {
            tokio::select! {
                biased;
                reach = log.applied_reaches(&target.peer, target.partition, at) => match reach {
                    Reach::Lost => {
                        return Some(WaitEnd { released: Released::BackupLost, waited: None })
                    }
                    Reach::Applied => {
                        let moved = current(at);
                        if moved == at {
                            let waited = self.awake.ran_since(enqueued).min(self.cap);
                            return Some(WaitEnd { released: Released::Applied, waited: Some(waited) });
                        }
                        at = moved;
                    }
                },
                () = &mut capped => {
                    return Some(WaitEnd { released: Released::Capped, waited: Some(self.cap) })
                }
                () = kick.notified() => return None,
            }
        }
    }

    /// Whether `target` is applied already.
    fn applied(&self, target: &HoldTarget) -> bool {
        self.changelog
            .as_ref()
            .is_some_and(|log| log.has_applied(&target.peer, target.partition, target.at))
    }

    /// Count an entry released for `reason`, under `applied` only: under
    /// `off` no entry is held, and none is counted.
    fn count(&self, reason: Released) {
        if self.level == SyncLevel::Applied {
            self.metrics.count_outbox_released(reason);
        }
    }
}

/// Wait until `fence` clears `call_ref`, then tell the head entry, queued
/// with the call's live copy at backup generation `read`, why it leaves:
/// [`Released::Superseded`] when the fence held or rechecks the call and its
/// backup wrote or deleted the stored record since (ADR-0045 item 12),
/// `released` otherwise.
async fn past_the_fence(
    fence: &crate::repl::ThawFence,
    call_ref: &str,
    read: Option<i64>,
    released: Released,
) -> Released {
    let fenced = fence.holds_effects(call_ref) || fence.rechecks(call_ref);
    fence.cleared(call_ref).await;
    match read {
        Some(read) if fenced && fence.backup_wrote_or_deleted_since(call_ref, read).await => {
            Released::Superseded
        }
        _ => released,
    }
}

/// Takes a drainer's outbox out of the map however the drainer ends.
struct DrainerExit<'a> {
    outboxes: &'a Outboxes,
    call_ref: &'a str,
    outbox: &'a Arc<CallOutbox>,
}

impl Drop for DrainerExit<'_> {
    fn drop(&mut self) {
        if !*self.outbox.done.borrow() {
            self.outboxes.forget(self.outboxes.calls(), self.call_ref, self.outbox);
        }
    }
}

impl CallOutbox {
    fn new() -> Self {
        Self {
            entries: Mutex::default(),
            next_id: std::sync::atomic::AtomicU64::new(0),
            sending: tokio::sync::Mutex::new(()),
            kick: Notify::new(),
            done: watch::Sender::new(false),
        }
    }

    fn entries(&self) -> MutexGuard<'_, VecDeque<Entry>> {
        locked(&self.entries, OUTBOX)
    }

    /// Queue `effects` behind every entry queued before, waiting for `wait`,
    /// the call's live copy at backup generation `read`, the wait observed
    /// when `timed`, the entry held in the depth by `counted`.
    fn queue(
        &self,
        wait: Option<HoldTarget>,
        read: Option<i64>,
        timed: bool,
        effects: Effects,
        counted: Counted,
    ) {
        let mut entries = self.entries();
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let enqueued = Instant::now();
        entries.push_back(Entry {
            id,
            wait,
            read,
            enqueued,
            timed,
            refusal: false,
            effects,
            counted,
        });
    }

    fn pop_front(&self) -> Option<Entry> {
        self.entries().pop_front()
    }
}

#[cfg(test)]
#[path = "outbox_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "outbox_depth_tests.rs"]
mod depth_tests;
