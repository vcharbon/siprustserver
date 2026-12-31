//! How a worker stands down: its own withdrawal from routing (ADR-0031 D6),
//! the `Draining` latch, and the D2 drain over its inputs, the end of the
//! calls no peer holds at its grace included (ADR-0055 §3).

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use b2bua_sdk::event::CallEvent;
use repl_net::frame::Partition;
use tokio::time::Instant;

use super::leave::leave;
use super::B2buaCore;
use crate::drain::{DrainBounds, GraceEnd};
use crate::repl::PeerLink;
use crate::router::RouterCtx;

/// How often [`B2buaCore::close_drained`] reads its peers' positions.
const HEAD_READ_TICK: Duration = Duration::from_millis(50);

impl B2buaCore {
    /// Whether this worker has observed its own endpoint withdrawn from routing
    /// (ADR-0031 D6): the proxy routes nothing new here. `false` without
    /// replication or on a membership that does not show the worker itself.
    pub fn is_withdrawn(&self) -> bool {
        self.supervisor.as_ref().is_some_and(|s| s.is_withdrawn())
    }

    /// Resolves once this worker has observed its own endpoint withdrawn
    /// from routing (ADR-0031 D6); never without replication or on a
    /// membership that does not show the worker itself. The host drains on it
    /// as on SIGTERM, and exits (ADR-0031 D5).
    pub async fn withdrawn(&self) {
        if let Some(supervisor) = &self.supervisor {
            let mut own = supervisor.self_endpoint();
            if own.wait_for(|own| own.is_withdrawn()).await.is_ok() {
                return;
            }
        }
        std::future::pending().await
    }

    /// Latch this worker into the `Draining` readiness state (SIGTERM → drain).
    /// OPTIONS then self-reports `200` with `X-Readiness: new=refuse;
    /// cause=draining` so the front proxy steers new calls away while in-flight
    /// calls finish. Terminal — never un-drains.
    ///
    /// SIGTERM wiring: the **runner** installs the `tokio::signal` SIGTERM hook
    /// that calls this; the library exposes the method rather than installing
    /// the hook so tests/embedders control the signal surface.
    pub fn begin_draining(&self) {
        self.readiness.set_draining();
    }

    /// [`begin_draining`](Self::begin_draining), opening the accept window
    /// `accept` on the latch: a new call reaching the worker is accepted that
    /// long after the latch's instant, then refused with a bare 503, and the
    /// drain takes no clean exit before it ends
    /// ([`DrainBounds::accept`](crate::drain::DrainBounds::accept)).
    pub fn begin_draining_accepting(&self, accept: std::time::Duration) {
        self.begin_draining();
        self.readiness.open_drain_window(accept);
    }

    /// Whether every live call this worker serves is held by a peer that has
    /// applied this worker's changelog head (ADR-0031 D2). The other copy's
    /// holder is `topology.bak` for a call this worker is primary for (the peer
    /// pulls the Backup flow) and `topology.pri` for a takeover copy it serves
    /// as backup (the peer pulls the Reclaim flow). An empty holder ordinal, a
    /// disconnected flow, a flow behind the head, or replication being off ⇒
    /// `false`: nothing proves the call survives this worker's exit.
    pub fn backups_caught_up(&self) -> bool {
        let Some(repl) = &self.repl_store else {
            return false;
        };
        backups_caught_up_in(&self.ctx, repl.changelog())
    }

    /// The probes the drain reads and the end it runs at its grace, OWNED —
    /// so a caller can run the drain without borrowing this core (the harness
    /// drives it across a paused timeline). The accept window reads unopened
    /// until [`begin_draining_accepting`](Self::begin_draining_accepting)
    /// opened one; once closed it stands for a withdrawal the membership of
    /// a static pool never shows.
    pub fn drain_probe(&self) -> crate::drain::DrainInputs {
        let ctx = self.ctx.clone();
        let changelog = self.repl_store.as_ref().map(|r| r.changelog().clone());
        let end_unheld = Arc::new({
            let (ctx, changelog, node) = (self.ctx.clone(), changelog.clone(), self.node.clone());
            move || node.enter(|| end_unheld(&ctx, changelog.as_ref()))
        });
        let supervisor = self.supervisor.clone();
        let limiter = self.ctx.limiter.clone();
        let readiness = self.readiness.clone();
        crate::drain::DrainInputs {
            active: self.active_calls_probe(),
            backups_caught_up: Arc::new(move || match &changelog {
                Some(cl) => backups_caught_up_in(&ctx, cl),
                None => false,
            }),
            withdrawn: Arc::new(move || supervisor.as_ref().is_some_and(|s| s.is_withdrawn())),
            accept_window: Arc::new(move || readiness.accept_window()),
            flush_releases: Arc::new({
                let (limiter, ctx) = (limiter.clone(), self.ctx.clone());
                move |within| {
                    let (limiter, ctx) = (limiter.clone(), ctx.clone());
                    Box::pin(async move {
                        let relay = crate::anchor::flush(&ctx, within);
                        tokio::join!(limiter.flush(within), relay).0
                    })
                }
            }),
            end_links: Arc::new({
                let ctx = self.ctx.clone();
                move |within| {
                    let ctx = ctx.clone();
                    Box::pin(async move { leave(&ctx, within).await })
                }
            }),
            releases_waiting: Arc::new({
                let ctx = self.ctx.clone();
                move || limiter.unsent() + crate::anchor::unsent(&ctx)
            }),
            outboxes_waiting: Arc::new({
                let ctx = self.ctx.clone();
                move || ctx.outboxes.depth() + ctx.replica_endings.load(Ordering::SeqCst)
            }),
            end_unheld,
        }
    }

    /// The close of a worker its drain returned on (ADR-0031 D2): its turns
    /// stop first, so no turn ends a call once the sink takes no more records,
    /// the calls still live left to their backups as the caught-up exit
    /// leaves them; the CDR sink closes within `bounds.cdr_flush`, then the
    /// worker waits, at most `bounds.head_read`, for every peer still in its
    /// membership that read its flows under this incarnation to report
    /// applying their heads. The writes it made last, the endings its grace
    /// made included, are then read before its streams end, so its departure
    /// leaves no stale copy to take over. The streams end before this returns, and the links
    /// of the front proxies with the process, after: the backup a proxy then hands a message
    /// to finds this worker gone. Returns the peers still behind when
    /// it stopped waiting.
    pub async fn close_drained(&self, bounds: DrainBounds) -> Vec<String> {
        self.ctx.dispatcher.halt();
        self.cdr().close(Instant::now() + bounds.cdr_flush).await;
        let until = Instant::now() + bounds.head_read;
        loop {
            let behind = self.peers_behind_head();
            let now = Instant::now();
            if behind.is_empty() || now >= until {
                self.fence.end_replication().await;
                return behind;
            }
            tokio::time::sleep(HEAD_READ_TICK.min(until - now)).await;
        }
    }

    /// The peers still in the membership that have not read this worker's
    /// flows to their heads ([`crate::repl::Changelog::peers_behind_head`]);
    /// a departed peer reads none.
    fn peers_behind_head(&self) -> Vec<String> {
        let (Some(repl), Some(supervisor)) = (&self.repl_store, &self.supervisor) else {
            return Vec::new();
        };
        let departed =
            |peer: &str| matches!(supervisor.peer_link(peer), PeerLink::Parked | PeerLink::Absent);
        repl.changelog().peers_behind_head().into_iter().filter(|p| !departed(p)).collect()
    }

    /// Graceful shutdown: latch `Draining` (so the proxy steers new calls away
    /// via the OPTIONS / `/ready` self-report) with its accept window
    /// ([`DrainBounds::accept`](crate::drain::DrainBounds::accept)), and once
    /// the window has closed wait for the first of:
    /// the live call map clearing, a withdrawn worker's backups holding every
    /// live call past the floor (ADR-0031 D2), or the grace; the limiter
    /// release queue, and the command queue of the media relay a worker
    /// given one holds, are flushed before the exit, a clean exit re-verified
    /// after it ([`drain_until_quiescent`](crate::drain::drain_until_quiescent)).
    /// Returns the named exit, the residual active-call count, how long it
    /// waited and what the flush did; the cut is never silent. `Draining` is
    /// the single home for the drain state — there is no second flag to keep
    /// in sync.
    pub async fn drain(&self, bounds: crate::drain::DrainBounds) -> crate::drain::DrainOutcome {
        self.begin_draining_accepting(bounds.accept);
        let outcome = crate::drain::drain_until_quiescent(self.drain_probe(), bounds).await;
        self.metrics.record_drain_exit(&outcome);
        let flush = outcome.release_flush;
        tracing::info!(
            reason = outcome.exit.label(),
            residual = outcome.residual,
            elapsed_ms = sip_clock::wall::millis_u64(outcome.elapsed),
            withdrawn = self.is_withdrawn(),
            release_flush = flush.outcome().label(),
            releases_queued = flush.queued,
            releases_given_up = flush.given_up,
            release_flush_ms = sip_clock::wall::millis_u64(flush.elapsed),
            "drain returned"
        );
        outcome
    }
}

/// The [`B2buaCore::backups_caught_up`] predicate over a context + changelog, so
/// both the borrowing accessor and the owned [`B2buaCore::drain_probe`] closure
/// read one implementation. The drain polls it every tick: it reads the distinct
/// topologies of the resident calls under one lock, no call cloned, and asks
/// each holder's flow once. A new call admitted and not born yet has no copy
/// anywhere, so no peer holds it. A call awaiting its routing decision is held
/// by no peer either: a copy would ask the decision again, past the start
/// bound or with the callee possibly dialled twice (ADR-0047 D4).
fn backups_caught_up_in(ctx: &RouterCtx, changelog: &crate::repl::Changelog) -> bool {
    use repl_net::frame::Partition;
    if ctx.unborn.count() > 0 || ctx.state.any_resident(crate::router::is_undecided) {
        return false;
    }
    let me = &ctx.config.self_ordinal;
    // A call naming no topology, or with no backup, names no holder: nothing
    // can be holding it.
    let Some(topologies) = ctx.state.live_topologies() else {
        return false;
    };
    topologies.iter().all(|(pri, bak)| {
        let (holder, partition) =
            if pri == me { (bak, Partition::Bak) } else { (pri, Partition::Pri) };
        !holder.is_empty() && changelog.flow_caught_up(holder, partition)
    })
}

/// End, at the drain's grace, each live call no peer holds: no backup, or a
/// holder that never reported applying the call under its bound identity.
/// Each gets the release turn of ADR-0050 §10; one still resident halfway
/// through the flush bound is discharged off the wire. A call a peer holds a
/// copy of is left to it. ADR-0055 §3 states why.
fn end_unheld(ctx: &Arc<RouterCtx>, changelog: Option<&crate::repl::Changelog>) -> GraceEnd {
    use crate::rules::operator_release::{AT_DRAIN_GRACE, TOPIC};
    let me = &ctx.config.self_ordinal;
    // A call not stored yet (before its first write) is held by no peer.
    let stored = |call_ref: &str, incarnation: &str| {
        let repl = ctx.state.repl_store();
        repl.is_some_and(|r| r.incarnation(call_ref).as_deref() == Some(incarnation))
    };
    let held = |call_ref: &str, (pri, bak): &(String, String)| {
        let (holder, partition) =
            if pri == me { (bak, Partition::Bak) } else { (pri, Partition::Pri) };
        !holder.is_empty()
            && changelog.is_some_and(|cl| cl.applied_any(holder, partition, call_ref))
    };
    let unheld: Vec<(String, String)> = ctx
        .state
        .active_call_holders()
        .into_iter()
        .filter(|c| {
            let held = c.owners.as_ref().is_some_and(|o| held(&c.call_ref, o));
            !(held && stored(&c.call_ref, &c.incarnation))
        })
        .map(|c| (c.call_ref, c.incarnation))
        .collect();
    for (call_ref, incarnation) in &unheld {
        let _ = ctx.reentry_tx.send(CallEvent::InternalEvent {
            call_ref: call_ref.clone(),
            topic: TOPIC.to_string(),
            outcome: AT_DRAIN_GRACE.to_string(),
            payload: serde_json::Value::Null,
            body: Vec::new(),
            incarnation: Some(incarnation.clone()),
        });
    }
    if !unheld.is_empty() {
        tracing::info!(
            node = observe::node(),
            ended = unheld.len(),
            "drain grace: ending the calls no peer holds"
        );
    }
    let ended = unheld.len();
    let refs: Arc<Vec<String>> =
        Arc::new(unheld.into_iter().map(|(call_ref, _)| call_ref).collect());
    let left = {
        let (ctx, refs) = (ctx.clone(), refs.clone());
        Arc::new(move || refs.iter().filter(|r| ctx.state.contains(r)).count())
    };
    let discharge_left = {
        let ctx = ctx.clone();
        Arc::new(move || {
            for call_ref in refs.iter().filter(|r| ctx.state.contains(r)) {
                let _ = ctx.reentry_tx.send(CallEvent::InternalEvent {
                    call_ref: call_ref.clone(),
                    topic: crate::reaper::REAPER_TOPIC.to_string(),
                    outcome: crate::reaper::OUTCOME_DISCHARGE.to_string(),
                    payload: serde_json::json!({}),
                    body: Vec::new(),
                    incarnation: None,
                });
            }
        })
    };
    GraceEnd { ended, left, discharge_left }
}
