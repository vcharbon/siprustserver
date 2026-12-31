//! [`Puller`] — the per-`(peer, flow)` replication **client FSM** (ADR-0014
//! §Stream topology).
//!
//! One `Puller` drives the client side for ONE peer ordinal on ONE **flow**
//! (`partition`): it opens a single-flow connection, issues a single
//! [`Frame::PullRequest`], and applies the long-lived stream of `Data` / `Noop`
//! the server pushes, reconnecting with exponential backoff across cuts. The
//! supervisor runs **two** pullers per peer — a **Reclaim** flow (`partition =
//! Pri`, arms timers / reclaims) and a **Backup** flow (`partition = Bak`, no
//! timers). The watermark `W` each resumes from is **owned by the
//! supervisor** (retained per `(ordinal, flow)` across Park/disconnect/re-add)
//! and passed in at construction.
//!
//! ## One stream, scan-then-tail (no second request)
//! The server treats a `PullRequest{ server, partition, since }` as the whole
//! contract, refusing it when it is not `server`, the peer pulled:
//! - `since == (0,0)` (cold) ⇒ it store-scans the flow's keyspace, streaming each
//!   live body as `Data` **all stamped `at = W = head@scan-start`**, then tails
//!   from `W` on the SAME socket. The **first catch-up `Noop`** ends the
//!   bootstrap — there is no terminal bootstrap `Noop` and no second request.
//! - `since > (0,0)` (warm) ⇒ it tails directly from `since`.
//!
//! ## No client-side apply-gate — `(p,b)` is the only idempotency
//! The puller applies **every** `Data` under the ADR-0014 `(p,b)` version-vector
//! rule; a re-delivered/stale frame is rejected by dominance, not by a watermark
//! compare. Every bootstrap frame shares `at = W`, so an `at <= W → skip` gate
//! would admit only the first and silently drop the rest.
//!
//! ## Watermark advances only on `Noop` and post-bootstrap tail `Data.at`
//! `W` is a pure **changelog position**, never the `(p,b)` vector. It advances on
//! a `Noop(head)` and on a post-bootstrap tail `Data.at` — **never** on a
//! bootstrap frame (they share `at = W`; advancing mid-scan then disconnecting
//! would skip the un-sent remainder). The per-run `bootstrapped` flag flips on
//! the first `Noop`; before it, frames apply ungated and do not move `W`.
//!
//! ## `ApplyMode = f(flow, bootstrapped)`
//! - **Backup** flow (`Bak`) — *Forward*, bootstrapped or not: apply unless
//!   dominated AND never behind the Element's own `b` (ADR-0031 D3). A bulk
//!   re-seed of `bak:{peer}` is a forward flush in bulk; the backup's progress
//!   is just as real there.
//! - **Reclaim** flow (`Pri`) — *Bootstrap* before the first `Noop` (recovering
//!   our own partition: take the replica's `(p,b)` as-is, ADR-0014 §3), then
//!   the *Reverse* rule after (`p_in == sp && b_in > sb`: a backup
//!   reverse-flushed one of our calls).
//!
//! ## FSM
//! ```text
//! Connecting → (send PullRequest) → Streaming{bootstrapped} → Backoff → Connecting
//! ```
//! - connect ok → send one `PullRequest{ partition, since = retained W }`.
//! - Backup flow, warm: the stream's first `Data` or `Noop` of a later
//!   incarnation than `since`'s tells the router the peer restarted
//!   ([`PeerRestarted`](crate::router::ReplCommand::PeerRestarted)).
//! - `Data{at}` → apply under `(p,b)`; if `bootstrapped`, `W = at` (+ Reclaim
//!   straggler [`ReclaimCall`](crate::router::ReplCommand::ReclaimCall)).
//! - `Noop{at}` → the first one first drops the copies an earlier cold pass
//!   carried and this one did not ([`carried`]) and (Reclaim flow) fires the
//!   bulk [`ReclaimAll`](crate::router::ReplCommand::ReclaimAll); then
//!   `current = true` (sticky) and `W` advances if greater; then the first one
//!   marks bootstrap-complete and flips `bootstrapped`.
//! - `ResetToBootstrap` → discard `W`, clear bootstrap-complete, bump
//!   `reset_gen`, disconnect (reconnect re-bootstraps from `(0,0)`).
//! - after a post-bootstrap `Data` and on every `Noop` → `Position{at}` back to
//!   the server, the only client→server frame past the opening `PullRequest`
//!   (ADR-0031 D2).
//! - recv `None` / send `Err` / a send blocked `send_stall_ms` / nothing
//!   received for `idle_timeout_ms` → `Backoff` (RETAIN W).
//! - a connect not established within `connect_timeout_ms` → `Backoff`.
//! - `Backoff`: `sleep(min(init·2^attempt, max))` + a select on cancel (a plain
//!   `sleep`+`select`, **not** a `DelayQueue` — CLAUDE.md aliasing hazard). A
//!   stream that stayed connected for `idle_timeout_ms` resets `attempt`: the
//!   next wait is the floor.
//! - Reclaim flow with a thaw fence (ADR-0045 item 12): each stream opens a
//!   catch-up of the peer before its request and its first `Noop` answers it,
//!   behind every command the stream sent the router before; a catch-up asked
//!   later leaves the stream and pulls again at once, a backoff included.
//! - a connect asked for at once ([`ConnectNow`]) ends the backoff and starts a
//!   connect in flight afresh; that connect's outcome answers it, and its
//!   failure does not advance `attempt` (ADR-0047 D1).
//!
//! ## Link liveness (ADR-0045)
//! The server sends a `Noop` at least every few seconds, so a stream that
//! delivers nothing for `idle_timeout_ms` stands for a peer that went silent
//! without a reset; the puller leaves it and pulls again from W. Both bounds
//! hold in every phase, bootstrap or not.
//!
//! ## Bootstrap hard timer (ADR-0011 X5 — liveness over completeness)
//! A cold puller arms one absolute deadline `now + bootstrap_hard_timeout_ms`.
//! While bootstrap is outstanding the connect wait **and** the first-`Noop` wait
//! race it; if it fires the puller goes **bootstrap-complete (best-effort)** so
//! the node boots and serves even when a peer is unreachable or pathologically
//! slow. It does **not** abandon the connection: it keeps streaming on the same
//! socket and the real first `Noop` (when it arrives) completes the bootstrap for
//! real.
//!
//! A cold stream that ends before its first `Noop` leaves W at `(0,0)`, so the
//! next pull scans again from the first key (`b2bua_repl_bootstrap_dropped_total`).
//! A scan cut at the same point on every pass never delivers the bodies past
//! it: the timer then completes the bootstrap with them missing, and warns on
//! a flow that reached its peer. What a completion gates, and what it never
//! stands for, is stated in `bootstrap_complete`.

use std::sync::Arc;
use std::time::Duration;

use call::MsgpackCodec;
use repl_net::frame::{Frame, Partition, Watermark, PROTO_VER};
use repl_net::transport::{ReplicationConnection, ReplicationNetwork};
use tokio::sync::watch;
use topology::Peer;

use super::{AddrResolver, DeleteStated, ReplicatingCallStore, RouterSink};

mod apply;
mod bootstrap_complete;
mod build;
mod carried;
mod config;
mod connect_now;
mod connecting;
mod held_meetings;
mod kept_addr;
mod status;
mod wiring;
use apply::{ApplyMode, ApplyOutcome};
pub(crate) use carried::CarriedCopies;
pub use config::{PullerConfig, DEFAULT_BOOTSTRAP_HARD_TIMEOUT_MS};
use connect_now::Asks;
pub use connect_now::{Attempt, ConnectNow};
pub(crate) use kept_addr::KeptAddr;
pub use status::{PullerStatus, ROUTER_AGE_BOUND};

/// What ended a single `run_once` connection attempt — drives the supervisor's
/// retention + the puller's own reconnect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RunOutcome {
    /// Connect failed → Backoff (attempt++).
    ConnectFailed,
    /// Connection cut or left after a successful connect → Backoff (retain
    /// W). `lasted`: the stream stayed connected for the idle bound, so the
    /// backoff starts again from its floor.
    Disconnected { lasted: bool },
    /// A catch-up was asked past the stream's (ADR-0045 item 12): it is
    /// opened again at once, the backoff where it stood.
    Reopen,
    /// The cancel signal fired (Park / shutdown) → stop running.
    Cancelled,
}

/// Result of racing a future against the cancel signal + the bootstrap hard
/// deadline ([`Puller::select_with_deadline`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SelectOutcome {
    /// The wrapped future finished first.
    Completed,
    /// The bootstrap hard deadline fired first.
    Deadline,
    /// The cancel signal fired (Park / shutdown).
    Cancelled,
}

/// Resolves once `cancel` reads `true` or its sender is gone: with no sender
/// left nothing can park the puller, so it stops. Cancel-safe, so a `select!`
/// arm can race it against the step in flight.
async fn cancelled(cancel: &mut watch::Receiver<bool>) {
    loop {
        if *cancel.borrow_and_update() {
            return;
        }
        if cancel.changed().await.is_err() {
            return;
        }
    }
}

/// Drives the client side for ONE `(peer, flow)`. Cheap to construct; `run` loops
/// until cancelled. The watermark + current flag are published on a `watch`
/// channel the supervisor reads.
pub struct Puller {
    /// The peer this puller replicates from (its `ordinal` identity + `host`).
    peer: Peer,
    /// This node's ordinal (apply-target keyspace resolution).
    self_ordinal: String,
    /// This worker's identity, stated on every flow it opens (ADR-0055 §6).
    identity: Option<String>,
    /// The **flow** this puller serves: `Pri` = Reclaim (arm timers / reclaim),
    /// `Bak` = Backup (no timers).
    partition: Partition,
    /// Resolves `peer` to a [`SocketAddr`](std::net::SocketAddr) **fresh on
    /// every connect attempt** (ADR-0012 D3) — so a restarted peer's new IP is
    /// picked up on reconnect without waiting on a membership delta.
    resolve: AddrResolver,
    network: Arc<dyn ReplicationNetwork>,
    /// Apply target — the local store.
    store: ReplicatingCallStore,
    config: PullerConfig,
    /// Published status (current flag + watermark) the supervisor observes.
    status_tx: watch::Sender<PullerStatus>,
    /// Replication observability (inbound apply counters + backup-held gauge).
    metrics: crate::metrics::B2buaMetrics,
    /// Sink to the router for fail-back commands (ADR-0011 X11 / ADR-0014): a
    /// **reactive reclaim** when a backup reverse-flushes one of our calls
    /// (Reclaim-flow tail `Put`) and the bulk reclaim on bootstrap completion.
    /// `None` outside a live `B2buaCore` (the sim/unit puller tests drive the
    /// store directly).
    repl_tx: Option<RouterSink>,
    /// The memory admission gate whose backup ceilings bound the replicas this
    /// node stores for its peers (ADR-0037). `None` stores every replica.
    capacity: Option<crate::capacity::CapacityGate>,
    /// Where an applied write of a primary is reported (ADR-0055 §13).
    turn_probe: crate::turn_probe::TurnProbes,
    /// Decoder for a stored Element's body. The Forward `Delete` guard reads the
    /// Element's lifecycle state, and the store persists the same encoding.
    codec: MsgpackCodec,
    /// When this puller's bootstrap started — the `duration_ms` on the
    /// bootstrap-complete lifecycle line. `None` for a warm resume (no
    /// bootstrap to time). Written from the single task that runs the FSM; the
    /// mutex is what keeps `&Puller` `Sync` across its awaits.
    bootstrap_started_at: std::sync::Mutex<Option<tokio::time::Instant>>,
    /// The bodies the last cold stream of this bootstrap applied before it
    /// ended short of its first catch-up `Noop`: what a hard timer running out
    /// between two streams reports. Zero from a first `Noop` or a
    /// `ResetToBootstrap` until a cold stream ends.
    scan_applied: std::sync::atomic::AtomicU64,
    /// The copies a batch refused, until it is read whole (ADR-0055 §7).
    held_meetings: held_meetings::HeldMeetings,
    /// What the cold passes of this bootstrap carried, swept once one
    /// catches up (ADR-0014 §8).
    carried: CarriedCopies,
    /// Where requests for a connect at once arrive
    /// ([`connect_now`](Self::connect_now)); `None` when no handle was made.
    /// Taken by [`run`](Self::run).
    asks: Option<connect_now::AskRx>,
    /// The peer's address as the last lookup that found one gave it, what a
    /// connect falls back on when a lookup finds none.
    kept: KeptAddr,
    /// This node's running time: the idle and connect bounds count it only
    /// (ADR-0045). A puller built alone counts the wall time.
    awake: super::Awake,
    /// The thaw fence a Reclaim stream answers (ADR-0045 item 12): each
    /// stream starts a catch-up of the peer, its first `Noop` answers it, and
    /// a catch-up asked past it opens the stream again. `None` answers none.
    thaw: Option<super::ThawFence>,
}

impl Puller {
    /// The peer ordinal this puller serves.
    pub fn peer_ordinal(&self) -> &str {
        &self.peer.ordinal
    }

    /// Whether this is the **Reclaim** flow (`partition = Pri`) — the only flow
    /// that arms timers and signals reclaim to the router.
    fn is_reclaim(&self) -> bool {
        self.partition == Partition::Pri
    }

    /// Stream-kind label for `b2bua_repl_applied_total{flow,…}`: `recovery` = the
    /// Pri/Reclaim flow (our own calls pulled back from a peer's backup), `backup`
    /// = the Bak flow (a peer's calls we hold as backup).
    fn flow_label(&self) -> &'static str {
        if self.is_reclaim() {
            "recovery"
        } else {
            "backup"
        }
    }

    /// One puller FSM transition, one line (ADR-0026): per `(peer, flow)` these
    /// are rare state changes, not per-call events.
    fn note_state(&self, state: &'static str, reason: &str) {
        tracing::info!(
            node = observe::node(),
            peer = %self.peer.ordinal,
            flow = self.flow_label(),
            state,
            reason,
            "puller state"
        );
    }

    /// Run the FSM until `cancel` flips to `true` (Park / shutdown) or its sender
    /// is dropped. `cancel` is a `watch` so the supervisor can interrupt a
    /// parked-out puller atomically.
    pub async fn run(mut self, mut cancel: watch::Receiver<bool>) {
        let mut asks = Asks::new(self.asks.take());
        let mut attempt: u32 = 0;
        // Arm the bootstrap hard deadline iff we start cold. A warm resume is
        // already `bootstrap_complete` (set in `new`), so no deadline is needed.
        let mut deadline: Option<tokio::time::Instant> =
            if self.status_tx.borrow().bootstrap_complete {
                self.note_state("warm", "resumed from a retained watermark");
                None
            } else {
                self.note_state("bootstrap_start", "cold watermark");
                Some(sip_clock::deadline::from_now(Duration::from_millis(
                    self.config.bootstrap_hard_timeout_ms,
                )))
            };

        loop {
            if *cancel.borrow() {
                return;
            }
            let outcome = self.run_once(&mut cancel, &mut deadline, &mut asks).await;
            self.status_tx.send_if_modified(|s| std::mem::replace(&mut s.streaming, false));
            match outcome {
                RunOutcome::Cancelled => return,
                RunOutcome::Reopen => {}
                outcome @ (RunOutcome::ConnectFailed | RunOutcome::Disconnected { .. }) => {
                    // ---- Backoff{attempt} ---- retain W (status already holds it).
                    if outcome == (RunOutcome::Disconnected { lasted: true }) {
                        attempt = 0;
                    }
                    // A connect made for a request leaves the backoff where it
                    // stood; a request pending skips the backoff.
                    if !asks.take_failed() {
                        attempt = attempt.saturating_add(1);
                    }
                    if asks.pending() {
                        self.note_state("backoff", "a connect is asked for at once");
                        continue;
                    }
                    let ms = self.config.backoff_ms(attempt);
                    self.note_state("backoff", &format!("attempt {attempt}, retry in {ms}ms"));
                    // The hard timer must keep ticking through backoff so an
                    // unreachable peer still becomes bootstrap-complete on time;
                    // a connect asked for at once ends it.
                    let asked = self.asked_now();
                    let backoff = async {
                        tokio::select! {
                            () = tokio::time::sleep(Duration::from_millis(ms)) => {}
                            () = asks.next() => {}
                            () = self.asked_past(asked) => {}
                        }
                    };
                    let fire_hard = self.select_with_deadline(backoff, &mut cancel, deadline);
                    match fire_hard.await {
                        SelectOutcome::Cancelled => return,
                        SelectOutcome::Deadline => {
                            self.bootstrap_timer_fired(None, "hard timeout while backing off");
                            deadline = None;
                        }
                        SelectOutcome::Completed => {}
                    }
                    // → Connecting (loop).
                }
            }
            // Once bootstrap is complete, drop the deadline so later reconnects
            // (warm) don't re-arm it.
            if self.status_tx.borrow().bootstrap_complete {
                deadline = None;
            }
        }
    }

    /// Race `fut` against the cancel signal and (optionally) the bootstrap hard
    /// deadline. Returns which fired. A `None` deadline means "no hard timer".
    async fn select_with_deadline<F: std::future::Future>(
        &self,
        fut: F,
        cancel: &mut watch::Receiver<bool>,
        deadline: Option<tokio::time::Instant>,
    ) -> SelectOutcome {
        match deadline {
            Some(at) => tokio::select! {
                _ = fut => SelectOutcome::Completed,
                _ = tokio::time::sleep_until(at) => SelectOutcome::Deadline,
                () = cancelled(cancel) => SelectOutcome::Cancelled,
            },
            None => tokio::select! {
                _ = fut => SelectOutcome::Completed,
                () = cancelled(cancel) => SelectOutcome::Cancelled,
            },
        }
    }

    /// Leave a stream that delivered nothing for `idle_timeout_ms`: the peer
    /// went silent without a reset (ADR-0045).
    fn left_idle(&self, connected_at: tokio::time::Instant) -> RunOutcome {
        self.note_state(
            "idle",
            &format!("nothing received for {}ms, pulling again", self.config.idle_timeout_ms),
        );
        self.ended(connected_at)
    }

    /// A stream connected at `connected_at` ended: the copies its last batch
    /// refused meet the live copy now.
    fn ended(&self, connected_at: tokio::time::Instant) -> RunOutcome {
        self.release_meetings();
        let idle = Duration::from_millis(self.config.idle_timeout_ms);
        RunOutcome::Disconnected { lasted: connected_at.elapsed() >= idle }
    }

    /// Leave a stream a catch-up was asked past: the copies its last batch
    /// refused meet the live copy now, and the next stream's request answers.
    fn reopened(&self) -> RunOutcome {
        self.note_state("reopen", "a catch-up is asked: pulling again at once");
        self.release_meetings();
        RunOutcome::Reopen
    }

    /// Send `frame` within `send_stall_ms`; `false` when the stream failed or
    /// the send stayed blocked (ADR-0045).
    async fn send(&self, conn: &dyn ReplicationConnection, frame: Frame) -> bool {
        let bound = Duration::from_millis(self.config.send_stall_ms);
        match tokio::time::timeout(bound, conn.send(frame)).await {
            Ok(sent) => sent.is_ok(),
            Err(_) => {
                self.note_state("stalled", "a send stayed blocked, pulling again");
                false
            }
        }
    }

    /// One connect-and-stream cycle: connect (racing the hard deadline), send the
    /// single `PullRequest{ partition, since = retained W }`, then apply the
    /// scan-then-tail stream until the socket cuts. A refused stream, the node
    /// reached speaking another protocol or being another node than the peer,
    /// is left with nothing of the peer read from it, the address it was
    /// reached at unknown, and pulled again after the backoff (ADR-0045).
    /// `deadline` is the bootstrap
    /// hard timer (X5); while bootstrap is outstanding the connect wait and the
    /// first-`Noop` wait race it, marking complete best-effort if it fires (the
    /// connection keeps streaming regardless — `*deadline` is set `None`).
    async fn run_once(
        &self,
        cancel: &mut watch::Receiver<bool>,
        deadline: &mut Option<tokio::time::Instant>,
        asks: &mut Asks,
    ) -> RunOutcome {
        // ---- Connecting ---- resolve fresh (D3) + connect.
        let conn = match self.connect(cancel, deadline, asks).await {
            Ok(conn) => conn,
            Err(outcome) => return outcome,
        };
        self.note_state("streaming", "connected");
        let connected_at = tokio::time::Instant::now();

        // One PullRequest opens this flow's stream from the retained W. `since ==
        // (0,0)` ⇒ the server store-scans this flow's keyspace (every frame
        // stamped `at = W = head@scan-start`) then tails from W on this SAME
        // socket; `since > (0,0)` ⇒ it tails directly. There is no second request.
        let since = self.status_tx.borrow().watermark;
        let req = Frame::PullRequest {
            proto_ver: PROTO_VER,
            caller: self.self_ordinal.clone(),
            server: self.peer.ordinal.clone(),
            identity: self.identity.clone(),
            partition: self.partition,
            since,
        };
        // A warm resume (W > (0,0)) tails directly — already past bootstrap, so
        // advance W and apply the Reverse rule from the first frame. A cold pull
        // starts pre-bootstrap: apply ungated, hold W until the first Noop.
        let mut bootstrapped = since != Watermark::new(0, 0);
        let opened = self.opening_catch_up();
        let mut answered = false;
        if !self.send(conn.as_ref(), req).await {
            if !bootstrapped {
                self.bootstrap_dropped(0);
            }
            return self.ended(connected_at);
        }
        // A Backup scan re-sends every live body the primary still offers
        // this node, so the refusals of an earlier stream say nothing about
        // it: they go (ADR-0037 item 4).
        if !bootstrapped && !self.is_reclaim() {
            self.store.clear_refusals_of(self.peer_ordinal());
        }
        let pass = self.carried.open_pass();
        let mut applied_in_bootstrap = 0u64;
        // The idle bound (ADR-0045): a stream that delivers nothing for this long
        // is left, whatever the phase.
        let idle = Duration::from_millis(self.config.idle_timeout_ms);
        let mut quiet_from = tokio::time::Instant::now();
        let mut incarnation_read = false;

        let outcome = loop {
            // While bootstrap is outstanding, race the first frame against the
            // hard deadline; once complete (or warm), race cancel only. Both
            // race the idle bound.
            let arm = if bootstrapped { None } else { *deadline };
            let held = !self.held_meetings.is_empty();
            let frame = match arm {
                Some(at) => tokio::select! {
                    f = conn.recv() => f,
                    () = self.awake.ran_for(quiet_from, idle) => {
                        break self.left_idle(connected_at);
                    }
                    () = tokio::time::sleep(held_meetings::BATCH_QUIET), if held => {
                        self.release_meetings();
                        continue;
                    }
                    _ = tokio::time::sleep_until(at) => {
                        // First Noop is taking too long. Mark complete best-effort
                        // for READINESS, materialise whatever partial pre-seed has
                        // arrived (Reclaim flow), then KEEP streaming on the same
                        // socket — the real Noop will complete it for real. No
                        // apply-gate collision exists to force a disconnect.
                        if self.is_reclaim() {
                            self.metrics.set_repl_bootstrap_last_applied(applied_in_bootstrap);
                            self.carried.reclaimed_early();
                            self.signal_reclaim_all();
                        }
                        self.bootstrap_timer_fired(
                            Some(applied_in_bootstrap),
                            "hard timeout awaiting the first catch-up Noop",
                        );
                        *deadline = None;
                        continue;
                    }
                    () = self.asked_past(opened) => break self.reopened(),
                    () = cancelled(cancel) => return RunOutcome::Cancelled,
                },
                None => tokio::select! {
                    f = conn.recv() => f,
                    () = self.awake.ran_for(quiet_from, idle) => {
                        break self.left_idle(connected_at);
                    }
                    () = tokio::time::sleep(held_meetings::BATCH_QUIET), if held => {
                        self.release_meetings();
                        continue;
                    }
                    () = self.asked_past(opened) => break self.reopened(),
                    () = cancelled(cancel) => return RunOutcome::Cancelled,
                },
            };
            if let Some(frame) = &frame {
                quiet_from = tokio::time::Instant::now();
                self.status_tx.send_modify(|s| s.heard(frame));
                incarnation_read = incarnation_read || self.read_incarnation(since, frame);
            }
            match frame {
                Some(Frame::Data {
                    at,
                    op,
                    partition,
                    call_ref,
                    call_gen,
                    call_bgen,
                    body_ttl_ms,
                    origin_now_ms,
                    indexes,
                    body,
                    answered,
                    incarnation,
                    discharged,
                }) => {
                    // Apply under the `(p,b)` rule for this flow + phase. No
                    // watermark gate — `(p,b)` dominance is the only idempotency.
                    let mode = match (self.is_reclaim(), bootstrapped) {
                        (true, true) => ApplyMode::Reverse,
                        (true, false) => ApplyMode::Bootstrap,
                        (false, _) => ApplyMode::Forward,
                    };
                    self.turn_probe.shared_step(
                        &self.self_ordinal,
                        crate::turn_probe::SharedStep::Record(&call_ref),
                    );
                    let write = apply::written(op, &body, &incarnation);
                    let refused = incarnation.clone();
                    let outcome = self
                        .apply_to_store(
                            op,
                            partition,
                            &call_ref,
                            call_gen,
                            call_bgen,
                            body_ttl_ms,
                            origin_now_ms,
                            &indexes,
                            body,
                            DeleteStated { answered, discharged },
                            incarnation,
                            mode,
                        )
                        .await;
                    // A replica refused at this backup's ceiling: the primary is
                    // told, and the call has no backup for life (ADR-0055 §3).
                    if outcome == ApplyOutcome::Shed
                        && !self.refuse(conn.as_ref(), at, &call_ref, refused.as_deref()).await
                    {
                        break self.ended(connected_at);
                    }
                    if !bootstrapped {
                        applied_in_bootstrap += 1;
                        self.note_carried(pass, at, &call_ref);
                    }
                    self.report_applied(mode, outcome, op, &call_ref, (call_gen, call_bgen)).await;
                    self.signal(mode, outcome, bootstrapped, &call_ref, write, origin_now_ms);
                    // Pre-bootstrap frames share `at = W`; only the post-bootstrap
                    // tail advances W.
                    if bootstrapped {
                        self.status_tx.send_modify(|s| s.watermark = at);
                        // Report the applied position so a withdrawn peer's drain
                        // can see its calls held here (ADR-0031 D2). Pre-bootstrap
                        // frames all share `at = W`: claiming W before the whole
                        // scan is applied would be false, so the bootstrap claim
                        // is made once, on the first catch-up `Noop`.
                        if !self.send(conn.as_ref(), Frame::Position { at }).await {
                            break self.ended(connected_at);
                        }
                    }
                }
                Some(Frame::Noop { at, .. }) => {
                    let first = !bootstrapped;
                    if first {
                        self.sweep_uncarried(pass, at).await;
                        if self.is_reclaim() {
                            self.metrics.bump_repl_bootstrap_seeded();
                            self.metrics.set_repl_bootstrap_last_applied(applied_in_bootstrap);
                            self.signal_reclaim_all();
                        }
                    }
                    self.status_tx.send_modify(|s| {
                        s.current = true;
                        if at > s.watermark {
                            s.watermark = at;
                        }
                    });
                    if first {
                        // First catch-up Noop ends the bootstrap: from here the
                        // tail advances W and (Reclaim) applies the Reverse rule.
                        bootstrapped = true;
                        self.scan_applied.store(0, std::sync::atomic::Ordering::Relaxed);
                        self.mark_bootstrap_complete(applied_in_bootstrap, "first catch-up Noop");
                        *deadline = None;
                    }
                    self.release_meetings();
                    if let Some(asked) = opened.filter(|_| !answered) {
                        self.caught_up(asked);
                    }
                    answered = true;
                    // Every `Noop` is answered with the position it announced:
                    // the first one is the bootstrap's own claim (every scan body
                    // is applied by now), the idle ones keep the claim fresh
                    // (ADR-0031 D2).
                    if !self.send(conn.as_ref(), Frame::Position { at }).await {
                        break self.ended(connected_at);
                    }
                }
                Some(Frame::ResetToBootstrap { .. }) => {
                    // The server says our `since` fell off the compacted tail.
                    // Discard W AND clear bootstrap-complete so the next connect
                    // re-runs the full scan-then-tail. Bump `reset_gen` so the
                    // supervisor pulls its retained watermark DOWN too (a respawn
                    // must not resume from the now-invalid W).
                    self.status_tx.send_modify(|s| {
                        s.watermark = Watermark::new(0, 0);
                        s.bootstrap_complete = false;
                        s.reset_gen = s.reset_gen.saturating_add(1);
                    });
                    // RE-ARM the bootstrap hard deadline (X5): without it the forced
                    // re-bootstrap has NO liveness escape — an unreachable peer
                    // fails every retry with `deadline == None`, and
                    // `all_bootstrapped()` pins the node NotReady until it returns.
                    // The re-bootstrap gets exactly the bound a cold boot gets.
                    *deadline = Some(sip_clock::deadline::from_now(Duration::from_millis(
                        self.config.bootstrap_hard_timeout_ms,
                    )));
                    *crate::poison::locked(
                        &self.bootstrap_started_at,
                        crate::poison::PULLER_BOOTSTRAP,
                    ) = Some(tokio::time::Instant::now());
                    self.scan_applied.store(0, std::sync::atomic::Ordering::Relaxed);
                    self.note_state("reset_to_bootstrap", "server dropped our watermark");
                    break self.ended(connected_at);
                }
                Some(Frame::StreamRefused { proto_ver, reason }) => {
                    self.metrics.bump_repl_stream_refused();
                    self.status_tx.send_modify(|s| s.peer_addr = None);
                    tracing::error!(
                        node = observe::node(),
                        peer = %self.peer.ordinal,
                        flow = self.flow_label(),
                        ours = PROTO_VER,
                        theirs = proto_ver,
                        reason,
                        "replication stream refused: another protocol, or another node at the peer's address"
                    );
                    break self.ended(connected_at);
                }
                // Client→server frames; never expected here. Ignore.
                Some(_) => {}
                None => break self.ended(connected_at),
            }
        };
        if !bootstrapped {
            self.bootstrap_dropped(applied_in_bootstrap);
        }
        outcome
    }
}

#[cfg(test)]
mod panicked_record_tests;
#[cfg(test)]
mod tests;
