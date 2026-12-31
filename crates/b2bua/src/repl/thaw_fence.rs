//! [`ThawFence`] — once this node runs again after it stopped past the freeze
//! bound, it acts on no call it is the primary of until the call's backup has
//! sent it every write made meanwhile (ADR-0045 item 12). A takeover the backup
//! wrote while this node was frozen then reaches it before anything it would
//! send, and the meeting contains it (ADR-0055 §7).
//!
//! - **A catch-up starts** on a gap past [`ThawBounds::freeze_gap`] in this
//!   node's running, every backup peer at once: the router's own (from its
//!   last stamp to a wake, read at the top of each turn and on each tick), or
//!   one the heartbeat recorded ([`Awake`]). One gap starts one catch-up, both
//!   readings of it included. A Reclaim stream that opens starts the catch-up
//!   of its peer alone.
//! - **It ends** with the first `Noop` of a Reclaim stream from the peer whose
//!   request left after it started, which the router reads behind every
//!   command that stream sent before it but those the readmission gate holds
//!   (ADR-0055 §8) ([`ReplCommand::CaughtUp`]); a stream
//!   open when a catch-up starts is opened again, so its next request answers.
//!   Past [`ThawBounds::catch_up`] from its start the held work proceeds.
//! - **Who holds**: the router the events of such a call, the commit a turn
//!   already dispatched or in flight before its write (one the backup wrote
//!   the call under lands nothing), the outbox its entries before they leave
//!   (a turn's entry queued before the backup wrote the call sends none of
//!   its SIP). A
//!   turn acts off the node only through its commit and the outbox, so the
//!   dispatcher holds nothing.
//! - **After the answer**, each call the peer backs, and each call this node
//!   reclaims whenever it does, reads its stored record at the start of a turn
//!   and before that turn lands, until one that finds no write of the backup
//!   past its live copy writes the call ([`rechecks`](ThawFence::rechecks)), and
//!   again from a write whose meeting waits. At the start, the
//!   copies meet ahead of the turn (`router::reclaim::meet_ahead`); a turn its
//!   worker took before the catch-up ended, or that such a write reached while
//!   it ran, lands nothing over that write.
//!   While the node reads as not running (the router's pulse older than the
//!   freeze bound, a heartbeat gap open, the node held) the commit and the
//!   outbox hold too, for at most the catch-up bound of running time.
//! - The out-of-dialog OPTIONS are answered throughout. A call born after
//!   the catch-up started, with no envelope yet, is not held; nor is a copy
//!   this node serves for another primary.
//!
//! [`ReplCommand::CaughtUp`]: crate::router::ReplCommand::CaughtUp

use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use tokio::time::Instant;

use super::awake::{Awake, BEAT};
use crate::loop_waits;
use crate::store::CallState;

/// `B2BUA_FREEZE_GAP_MS`, as it defaults.
pub const DEFAULT_FREEZE_GAP_MS: u64 = 2_000;
/// `B2BUA_THAW_CATCHUP_MS`, as it defaults.
pub const DEFAULT_THAW_CATCHUP_MS: u64 = 2_000;

/// The fence's two bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThawBounds {
    /// A gap in this node's running longer than this starts a catch-up. At
    /// most the router age a backup still reads as live and the idle bound,
    /// so every gap a backup may have confirmed a death across is one.
    pub freeze_gap: Duration,
    /// How long held work waits for a catch-up.
    pub catch_up: Duration,
}

impl Default for ThawBounds {
    fn default() -> Self {
        Self {
            freeze_gap: Duration::from_millis(DEFAULT_FREEZE_GAP_MS),
            catch_up: Duration::from_millis(DEFAULT_THAW_CATCHUP_MS),
        }
    }
}

/// The fence (module doc). Cheap to clone; every clone reads one state.
#[derive(Clone)]
pub struct ThawFence(Arc<Inner>);

struct Inner {
    bounds: ThawBounds,
    awake: Awake,
    pulse: Arc<sip_txn::LoopPulse>,
    calls: CallState,
    self_ordinal: String,
    state: watch::Sender<State>,
}

#[derive(Clone, Debug, Default)]
struct State {
    /// The catch-up of each peer a Reclaim stream ever opened from.
    peers: HashMap<String, CatchUp>,
    /// The last gap that started a catch-up, `(start, end)`.
    last_gap: Option<(Instant, Instant)>,
    /// The calls whose next landing reads their stored record first, each with
    /// the last write of its backup a turn met ahead.
    rechecked: HashMap<String, Option<i64>>,
}

#[derive(Clone, Copy, Debug)]
struct CatchUp {
    /// The last catch-up asked of the peer.
    asked: u64,
    /// The last catch-up a stream of the peer answered.
    answered: u64,
    /// When the last one asked stops holding work.
    until: Instant,
}

impl CatchUp {
    /// When a catch-up still holds work, `None` once answered or past its
    /// bound.
    fn holds_until(&self, now: Instant) -> Option<Instant> {
        (self.asked > self.answered && now < self.until).then_some(self.until)
    }
}

impl ThawFence {
    /// The fence of the node whose router stamps `pulse`, whose running time
    /// `awake` records, and whose calls `calls` holds as `self_ordinal`.
    pub fn new(
        bounds: ThawBounds,
        awake: Awake,
        pulse: Arc<sip_txn::LoopPulse>,
        calls: CallState,
        self_ordinal: String,
    ) -> Self {
        let state = watch::Sender::new(State::default());
        Self(Arc::new(Inner { bounds, awake, pulse, calls, self_ordinal, state }))
    }

    /// The router woke now, `gap` after its last stamp: a gap past the freeze
    /// bound, or one the heartbeat recorded, starts a catch-up.
    pub(crate) fn router_woke(&self, gap: Duration) {
        if gap > self.0.bounds.freeze_gap {
            let now = Instant::now();
            self.gap(now.checked_sub(gap).unwrap_or(now), now);
        }
        self.heartbeat_gap();
    }

    /// The last gap the heartbeat recorded starts a catch-up when it is past
    /// the freeze bound and none started on it yet.
    fn heartbeat_gap(&self) {
        if let Some((start, end)) = self.0.awake.last_gap() {
            if end.saturating_duration_since(start) > self.0.bounds.freeze_gap {
                self.gap(start, end);
            }
        }
    }

    /// The gap `(start, end)`: a catch-up of every peer, unless it meets the
    /// last gap one started on.
    fn gap(&self, start: Instant, end: Instant) {
        let catch_up = self.0.bounds.catch_up;
        self.0.state.send_if_modified(|s| {
            if let Some(last) = s.last_gap.as_mut().filter(|last| start <= last.1) {
                last.1 = last.1.max(end);
                return false;
            }
            s.last_gap = Some((start, end));
            let until = Instant::now() + catch_up;
            for peer in s.peers.values_mut() {
                peer.asked += 1;
                peer.until = until;
            }
            tracing::info!(
                node = observe::node(),
                gap_ms = sip_clock::wall::millis_u64(end.saturating_duration_since(start)),
                peers = s.peers.len(),
                "thaw: the calls wait for their backups to catch up"
            );
            true
        });
    }

    /// A Reclaim stream from `peer` is about to send its request: the catch-up
    /// its first `Noop` answers. It starts one when the last one was answered:
    /// one held already is answered by this stream, and after one that ran
    /// out its bound unanswered none starts until a stream answers, so a
    /// backup that answers nothing holds this node's work once, not at every
    /// reconnect.
    pub(crate) fn stream_opening(&self, peer: &str) -> u64 {
        let catch_up = self.0.bounds.catch_up;
        let mut asked = 0;
        self.0.state.send_modify(|s| {
            let now = Instant::now();
            let entry = s.peers.entry(peer.to_string()).or_insert(CatchUp {
                asked: 0,
                answered: 0,
                until: now,
            });
            if entry.asked == entry.answered {
                entry.asked += 1;
                entry.until = now + catch_up;
            }
            asked = entry.asked;
        });
        asked
    }

    /// The router read `peer`'s stream answer the catch-up `asked`: each
    /// call `peer` backs is rechecked from now, before any work the catch-up
    /// held proceeds.
    pub(crate) fn caught_up(&self, peer: &str, asked: u64) {
        if !self.0.state.borrow().peers.get(peer).is_some_and(|e| asked > e.answered) {
            return;
        }
        let mut gone = self.0.state.borrow().rechecked.clone();
        gone.retain(|call_ref, _| self.0.calls.topology(call_ref).is_none());
        let backed = self.0.calls.backed_by(&self.0.self_ordinal, peer);
        self.0.state.send_if_modified(|s| match s.peers.get_mut(peer) {
            Some(entry) if asked > entry.answered => {
                entry.answered = asked;
                s.rechecked.retain(|call_ref, _| !gone.contains_key(call_ref));
                s.rechecked.extend(backed.into_iter().map(|call_ref| (call_ref, None)));
                true
            }
            _ => false,
        });
    }

    /// Resolves once a catch-up of `peer` later than `opened` is asked.
    pub(crate) async fn asked_past(&self, peer: &str, opened: u64) {
        let mut rx = self.0.state.subscribe();
        loop {
            if rx.borrow_and_update().peers.get(peer).is_some_and(|e| e.asked > opened) {
                return;
            }
            if rx.changed().await.is_err() {
                return std::future::pending().await;
            }
        }
    }

    /// The last catch-up asked of `peer`; `0` before any.
    pub(crate) fn asked(&self, peer: &str) -> u64 {
        self.0.state.borrow().peers.get(peer).map_or(0, |e| e.asked)
    }

    /// Whether the router holds the events of `call_ref` now: its backup's
    /// catch-up is held.
    #[cfg(test)]
    pub(crate) fn holds(&self, call_ref: &str) -> bool {
        self.holding(call_ref).is_some()
    }

    /// The backup whose catch-up holds the events of `call_ref` now.
    pub(crate) fn holding(&self, call_ref: &str) -> Option<String> {
        self.backup_of(call_ref).filter(|backup| self.holds_for(backup))
    }

    /// Whether the router holds the events of the calls `backup` backs now.
    pub(crate) fn holds_for(&self, backup: &str) -> bool {
        self.heartbeat_gap();
        self.held_until(backup).is_some()
    }

    /// Whether a turn of `call_ref` reads the call's stored record before it
    /// lands: the call's backup answered a catch-up, this node reclaimed the
    /// call, or a write of it gave way to that backup's, since a turn that
    /// found no write of that backup past its live copy last wrote it.
    pub(crate) fn rechecks(&self, call_ref: &str) -> bool {
        self.0.state.borrow().rechecked.contains_key(call_ref)
    }

    /// A turn of `call_ref` that found no write of its backup past its live copy
    /// writes the call. No waiter is woken: none waits on the rechecks.
    pub(crate) fn recheck_passed(&self, call_ref: &str) {
        self.0.state.send_if_modified(|s| {
            s.rechecked.remove(call_ref);
            false
        });
    }

    /// This node made its own call `call_ref` resident from its stored record:
    /// it is rechecked from now, whenever its backup answered. No waiter is
    /// woken: none waits on the rechecks.
    pub(crate) fn reclaimed(&self, call_ref: &str) {
        self.recheck(call_ref);
    }

    /// A write of this node's call `call_ref` gave way to one its backup had
    /// stored past the live copy: it is rechecked from now, so its next turn
    /// meets that write first.
    pub(crate) fn overtaken(&self, call_ref: &str) {
        self.recheck(call_ref);
    }

    /// The backup's write of `call_ref` is stored and its meeting waits: the
    /// call, when live here, is rechecked from now. One that is not is rechecked
    /// once [`reclaimed`](Self::reclaimed).
    pub(crate) fn meeting_held(&self, call_ref: &str) {
        if self.0.calls.topology(call_ref).is_some() {
            self.recheck(call_ref);
        }
    }

    fn recheck(&self, call_ref: &str) {
        self.0.state.send_if_modified(|s| {
            s.rechecked.insert(call_ref.to_string(), None);
            false
        });
    }

    /// Whether a turn of `call_ref`, whose live copy stands at backup
    /// generation `read`, meets its stored record first: the call is rechecked
    /// and the record carries a later write of the backup no turn met ahead.
    /// One write is met ahead once: a meeting that leaves the live copy as it
    /// was (it awaits the backup's ending) leaves the write past it, and arms
    /// the timers whose turns come here again.
    pub(crate) async fn meets_ahead(&self, call_ref: &str, read: i64) -> bool {
        let last = self.0.state.borrow().rechecked.get(call_ref).copied();
        let Some(last) = last else { return false };
        let stored = self.0.calls.peek_reclaimable_raw(call_ref).await;
        let Some(wrote) = stored.and_then(|(copy, _)| copy.topology).map(|t| t.bak_gen) else {
            return false;
        };
        if wrote <= last.map_or(read, |met| met.max(read)) {
            return false;
        }
        self.0.state.send_if_modified(|s| {
            if let Some(met) = s.rechecked.get_mut(call_ref) {
                *met = Some(wrote);
            }
            false
        });
        true
    }

    /// Whether some peer's catch-up holds work now.
    pub(crate) fn catching_up(&self) -> bool {
        let now = Instant::now();
        self.0.state.borrow().peers.values().any(|e| e.holds_until(now).is_some())
    }

    /// Whether the outbox holds an entry of `call_ref` now: its backup's
    /// catch-up is held, or the node reads as not running.
    pub(crate) fn holds_effects(&self, call_ref: &str) -> bool {
        self.heartbeat_gap();
        self.backup_of(call_ref)
            .is_some_and(|peer| self.held_until(&peer).is_some() || self.not_running())
    }

    /// Resolves once work on `call_ref` may proceed: its backup's catch-up
    /// answered or past its bound, and the node running again or this wait
    /// past the catch-up bound of running time.
    pub(crate) async fn cleared(&self, call_ref: &str) {
        loop_waits::entered(loop_waits::THAW_FENCE, call_ref);
        let Some(peer) = self.backup_of(call_ref) else { return };
        let from = Instant::now();
        let mut rx = self.0.state.subscribe();
        loop {
            self.heartbeat_gap();
            drop(rx.borrow_and_update());
            let held = self.held_until(&peer);
            let stopped =
                self.not_running() && self.0.awake.ran_since(from) < self.0.bounds.catch_up;
            if held.is_none() && !stopped {
                return;
            }
            let next_beat = Instant::now() + BEAT;
            let wake = held.map_or(next_beat, |until| until.min(next_beat));
            tokio::select! {
                changed = rx.changed() => if changed.is_err() { return },
                () = tokio::time::sleep_until(wake) => {}
            }
        }
    }

    /// The earliest instant a held catch-up stops holding work; `None` while
    /// none holds.
    pub(crate) fn next_bound(&self) -> Option<Instant> {
        let now = Instant::now();
        self.0.state.borrow().peers.values().filter_map(|e| e.holds_until(now)).min()
    }

    /// Resolves on the next change of any catch-up from this call on.
    pub(crate) fn changed(&self) -> impl Future<Output = ()> {
        let mut rx = self.0.state.subscribe();
        async move {
            if rx.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    }

    /// Until when `peer`'s catch-up holds work.
    fn held_until(&self, peer: &str) -> Option<Instant> {
        let now = Instant::now();
        self.0.state.borrow().peers.get(peer).and_then(|e| e.holds_until(now))
    }

    /// Whether this node reads as not running: its router's pulse older than
    /// the freeze bound, or its heartbeat late or held.
    fn not_running(&self) -> bool {
        self.0.pulse.age() > self.0.bounds.freeze_gap || self.0.awake.not_running()
    }

    /// The backup generation of this node's live copy of `call_ref`, when
    /// this node is its primary.
    pub(crate) fn backup_gen(&self, call_ref: &str) -> Option<i64> {
        self.backup_of(call_ref)?;
        self.0.calls.topology(call_ref).map(|t| t.bak_gen)
    }

    /// Whether the backup of `call_ref` wrote the call since this node's copy
    /// stood at backup generation `read`: the stored record carries a later
    /// write of the backup.
    pub(crate) async fn backup_wrote_since(&self, call_ref: &str, read: i64) -> bool {
        let stored = self.0.calls.peek_reclaimable_raw(call_ref).await;
        stored.and_then(|(copy, _)| copy.topology).is_some_and(|t| t.bak_gen > read)
    }

    /// [`backup_wrote_since`](Self::backup_wrote_since), the backup's delete
    /// of the stored record included: read for a call a committed turn
    /// stored, so a call still live here with no stored record had it deleted
    /// by its backup (its discharge, ADR-0047 D8).
    pub(crate) async fn backup_wrote_or_deleted_since(&self, call_ref: &str, read: i64) -> bool {
        match self.0.calls.peek_reclaimable_raw(call_ref).await {
            Some((copy, _)) => copy.topology.is_some_and(|t| t.bak_gen > read),
            None => self.0.calls.topology(call_ref).is_some(),
        }
    }

    /// The backup of `call_ref` when this node is its primary.
    fn backup_of(&self, call_ref: &str) -> Option<String> {
        let topology = self.0.calls.topology(call_ref)?;
        (topology.pri == self.0.self_ordinal && topology.bak != self.0.self_ordinal)
            .then_some(topology.bak)
    }
}

#[cfg(test)]
#[path = "thaw_fence_tests.rs"]
mod tests;
