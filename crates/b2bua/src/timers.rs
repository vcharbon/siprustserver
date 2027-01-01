//! `TimerService` — one `tokio_util::time::DelayQueue` driver holding every
//! pending B2BUA timer (keepalive, no-answer, max-duration, terminating-safety,
//! …). Reuses the single-`DelayQueue` shape from sip-txn (ADR-0007) but with a
//! B2BUA-local driver (sip-txn's queue is private to its actor). Rides
//! `tokio::time`, so `pause`/`advance` drives it in tests.
//!
//! On expiry the driver emits a [`CallEvent::Timer`] on its fire channel; the
//! router selects on that channel and routes it through the per-call dispatcher
//! exactly like an inbound message — so timer handling shares the per-call FIFO.
//! The fire carries the timer's key, the generation it was armed under and the
//! incarnation of the call that scheduled it: the router drops a fire whose
//! key and generation the call's ledger no longer holds, and one of an
//! earlier call on its `call_ref`.
//!
//! ## Cancellation: epoch correctness **+** physical `Key` removal
//!
//! A `DelayQueue` `Key` is a bare slab index with no generation stamp: when an
//! entry expires or is removed, its slot is freed and the **next insert reuses
//! it, yielding the same `Key` value**. A *stale* `timer → Key` map therefore
//! aliases, and `try_remove(stale_key)` then evicts whatever *live* timer now
//! occupies that slot — a silent, catastrophic wrong-timer cancel (e.g. a
//! per-leg timer's cancel killing the rescheduled keepalive). See
//! `[[test-time clock & timers]]` in CLAUDE.md.
//!
//! The aliasing hazard needs a **stale** key — one held past the moment its
//! entry left the queue. We never hold one, so we *can* safely keep `Key`s and
//! physically remove. The driver is a single task (Schedule / Cancel / expiry
//! never interleave), and `active` is the authoritative record of queue
//! membership: every entry that expires is removed from `active` in the same
//! turn it fires, and every Cancel/CancelAll/reschedule removes its entry from
//! both `active` *and* the queue together. So a `Key` stored in `active` always
//! points at a still-queued entry — there is no stale-key window for
//! `try_remove` to alias into.
//!
//! Each entry therefore carries both a monotonic `epoch` and its `Key`:
//!
//! - **Physical removal (the why):** Cancel/CancelAll/reschedule call
//!   `try_remove(&key)` so a cancelled timer's slot is reclaimed *immediately*,
//!   not at its original deadline. Without this, a per-call `GlobalDuration`
//!   timer (default 1 h) cancelled by a 30 s call's BYE lingers ~3570 s as a
//!   tombstone; under steady load the queue grows to ≈ `arrival_rate × 3600`
//!   (~850k entries at ~100 cps) and the oversized timing wheel drives a
//!   monotonic CPU climb that looks like a leak but isn't. Physical removal
//!   keeps `queue.len()` ≈ the live timer count. This is the concrete instance
//!   of the CLAUDE.md rule "all per-call state MUST be released at call end."
//! - **Epoch (the backstop):** a `Fired` is delivered only if its epoch still
//!   matches `active`. So even if a removal were ever missed, a superseded or
//!   cancelled entry that slipped through still drops as a tombstone instead of
//!   mis-firing. Correctness never depends on the removal having happened —
//!   `try_remove` only bounds the queue size.
//!
//! ## A panic
//!
//! The driver's turn on one timer runs behind a boundary of its own
//! (`timers::driver`, ADR-0051 §5).

use sip_clock::Clock;
use tokio::sync::mpsc;

use call::{TimerEntry, TimerKey};

use crate::metrics::B2buaMetrics;
use crate::turn_probe::TurnProbes;
use b2bua_sdk::event::CallEvent;

/// The commands the driver's channel holds before a sender waits.
const COMMAND_BACKLOG: usize = 1024;

enum TimerCmd {
    Schedule { entry: TimerEntry, call_ref: String, incarnation: Option<String> },
    Cancel { call_ref: String, key: TimerKey },
    CancelAll { call_ref: String },
}

/// Clone-cheap timer scheduling handle.
#[derive(Clone)]
pub struct TimerService {
    cmd_tx: mpsc::Sender<TimerCmd>,
    driver: tokio::task::AbortHandle,
}

impl TimerService {
    /// Spawn the driver with no metrics (the gauges are discarded). Tests use
    /// this; the production worker uses [`spawn_with_metrics`](Self::spawn_with_metrics).
    pub fn spawn(clock: Clock) -> (Self, mpsc::UnboundedReceiver<CallEvent>) {
        Self::spawn_with_metrics(clock, B2buaMetrics::default())
    }

    /// Spawn the driver, reporting the live timer-queue gauges
    /// (`b2bua_timer_queue_len` / `b2bua_timer_live`) into `metrics` on every
    /// state change. Returns the handle + the channel of fired timer events the
    /// router consumes.
    pub fn spawn_with_metrics(
        clock: Clock,
        metrics: B2buaMetrics,
    ) -> (Self, mpsc::UnboundedReceiver<CallEvent>) {
        Self::spawn_probed(clock, metrics, (TurnProbes::default(), String::new()))
    }

    /// [`spawn_with_metrics`](Self::spawn_with_metrics) on the node `probed`
    /// names, its probe told of each timer the driver arms or fires.
    pub(crate) fn spawn_probed(
        clock: Clock,
        metrics: B2buaMetrics,
        probed: (TurnProbes, String),
    ) -> (Self, mpsc::UnboundedReceiver<CallEvent>) {
        #[expect(clippy::disallowed_methods, reason = "COMMAND_BACKLOG is not zero")]
        let (cmd_tx, cmd_rx) = mpsc::channel(COMMAND_BACKLOG);
        // The fire channel is UNBOUNDED on purpose: timer fires are already bounded
        // by real time and by the live `DelayQueue` entries (one per scheduled
        // timer). A bounded buffer smaller than the queue could silently drop a
        // keepalive/no-answer/max-duration fire on overflow — and the router's
        // single consumer awaits real I/O between drains, so a paused-clock advance
        // crossing many deadlines, or a scale burst, could overflow it. Load-
        // shedding still happens downstream at the bounded, *counted* per-call
        // dispatcher. Do NOT use a blocking `send().await` here: the driver shares
        // its task with the cmd channel, so blocking on a full fire channel would
        // deadlock against the router draining via cmd.
        let (fire_tx, fire_rx) = mpsc::unbounded_channel();
        let driver = observe::spawn_keeping_node(shared_loop::run(driver::run(
            clock, cmd_rx, fire_tx, metrics, probed,
        )));
        (Self { cmd_tx, driver: driver.abort_handle() }, fire_rx)
    }

    /// The driver task.
    pub fn task(&self) -> tokio::task::AbortHandle {
        self.driver.clone()
    }

    /// Arm `entry` for the call `call_ref` whose incarnation is
    /// `incarnation` (`call::Call::incarnation`), which its fire carries.
    pub async fn schedule(&self, entry: TimerEntry, call_ref: String, incarnation: Option<String>) {
        let _ = self.cmd_tx.send(TimerCmd::Schedule { entry, call_ref, incarnation }).await;
    }

    /// Disarm the call's timer `key`.
    pub async fn cancel(&self, call_ref: String, key: TimerKey) {
        let _ = self.cmd_tx.send(TimerCmd::Cancel { call_ref, key }).await;
    }

    pub async fn cancel_all(&self, call_ref: String) {
        let _ = self.cmd_tx.send(TimerCmd::CancelAll { call_ref }).await;
    }

    /// Re-arm a hydrated call's persisted timer intents into this node's driver.
    ///
    /// Called once, on the materialisation of a call from a replica
    /// (`router::materialise`, on the pass that inserted the copy).
    /// The live `DelayQueue` is per-node and is NOT replicated, so a call
    /// materialized from a backup partition arrives with no live timers here;
    /// without this re-arm its keepalive never probes the peer and its
    /// duration/no-answer caps never reap it, so `active_calls` leaks on the
    /// takeover node (the failover analogue of the no-BYE leak).
    ///
    /// Each `TimerEntry.fire_at` is an **absolute wall deadline** (epoch ms),
    /// minted from `now_ms()` on whichever node first scheduled it (and replicated
    /// as part of the `Call`). The driver rebuilds a local monotonic timer as
    /// `fire_at - now_ms()`, at least zero and at most
    /// [`MAX_DELAY`](sip_clock::delay_queue::MAX_DELAY):
    ///
    /// - **Past-due** (`fire_at <= now_ms()`) → zero delay → fires on the next
    ///   driver tick, then routes through the rules exactly like any timer fire
    ///   (keepalive re-arms its next interval; a duration/no-answer cap reaps the
    ///   call). Nothing is dropped or recomputed.
    /// - **Beyond the ceiling** → armed at the ceiling, the longest delay the
    ///   queue holds.
    /// - Re-arm is idempotent: any later rule-emitted `ScheduleTimer` for the same
    ///   `(call_ref, key)` supersedes the restored entry via the driver's epoch
    ///   bump. A restored entry keeps its key and generation, so a fire of an
    ///   instance the ledger replaced meanwhile is still told stale.
    ///
    /// **Wall-time reliance (bounded at the replication boundary).** `fire_at`
    /// came from the *dead* node's clock and is compared against *this* node's
    /// `now_ms()`, so the reconstructed deadline is only as accurate as the two
    /// nodes' wall clocks agree. That residual is **corrected before restore**:
    /// the router re-anchors every instant of a rehydrated copy by the
    /// `skew_offset_ms` the replication boundary persisted, composed across every
    /// hop (ADR-0055 §9), so this driver receives deadlines already in
    /// its own clock frame and its `fire_at − now_ms` math bounds skew to
    /// ~replication latency instead of trusting the dead node's clock unboundedly.
    /// The driver itself stays clock-skew-agnostic — NO re-anchor/smoothing logic
    /// lives here (ADR-0014); all of it is in the router hydration path. This is the
    /// one place `now_ms()` is a behavioural, cross-node input — see the HA note in
    /// `sip-clock`'s crate docs. Under the simulated clock there is a single process
    /// and one paused `tokio::time` timeline, so `fire_at` and `now_ms()` ride the
    /// *same* `Instant` with zero real skew (the harness exercises the past-due path
    /// deterministically; the failover harness's per-node clock-anchor-offset knob
    /// injects deterministic inter-node skew to exercise the re-anchor seam).
    pub async fn restore(&self, entries: Vec<TimerEntry>, call_ref: String, incarnation: &str) {
        for entry in entries {
            self.schedule(entry, call_ref.clone(), Some(incarnation.to_string())).await;
        }
    }
}

mod driver;
#[cfg(test)]
mod panicked_tests;
#[cfg(test)]
mod tests;
