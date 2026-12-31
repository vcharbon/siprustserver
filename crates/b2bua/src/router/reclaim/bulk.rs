//! The bulk reboot reclaim and the one-call straggler reclaim: this node
//! re-serving its own `pri:{self}` partition (ADR-0011 X11 / ADR-0014). The
//! bulk reclaim's two passes are taken a call at a time here; the router loop
//! runs them a bounded batch per turn (`router::bulk_reclaim`).

use std::collections::{BTreeSet, HashSet};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;

use call::{Call, TimerType};
use futures_util::FutureExt;
use tokio::sync::watch;

use super::super::materialise::{
    arm, materialise, may_be_taken_over_for_an_invite, over_for_its_primary, place_parked,
    Materialised, Origin, Reason,
};
use super::super::restore_hygiene::{reanchor, Smoothing};
use super::super::undecided::{
    is_undecided, owe_unrecorded_admit, settle_off_the_loop, settle_undecided,
};
use super::super::unrecoverable::record_reads;
use super::super::{ReplCommand, RouterCtx};
use super::deferred;
use super::panicked_restore::{arm_again, park_again, Taken};
use crate::store::{Measured, PartitionRole, StoreError};
use crate::turn_probe::SharedStep;

/// The `callRef` of every live body of this node's own `pri:{self}`
/// partition, in `callRef` order: what the bulk park takes, nothing decoded.
pub(in crate::router) fn own_partition(ctx: &RouterCtx) -> BTreeSet<String> {
    let own = &ctx.config.self_ordinal;
    ctx.state.partition_refs(PartitionRole::Primary, own).into_iter().collect()
}

/// What a bulk park did, reported once its pass ends: the per-reboot
/// completeness gauges and the pass's lifecycle line.
pub(in crate::router) struct ParkTally {
    start_ms: i64,
    active_before: u64,
    /// Bodies read and decoded.
    scanned: u64,
    /// Calls made resident and parked, or discharged as ended.
    materialized: u64,
    announced: u64,
    deferred: u64,
}

impl ParkTally {
    /// A tally opened as a pass starts.
    pub(in crate::router) fn start(ctx: &RouterCtx) -> Self {
        Self {
            start_ms: ctx.clock.now_ms(),
            active_before: ctx.state.active_count() as u64,
            scanned: 0,
            materialized: 0,
            announced: 0,
            deferred: 0,
        }
    }

    /// Publish the pass's `scanned` and `materialized` gauges and its line.
    pub(in crate::router) fn report(&self, ctx: &RouterCtx) {
        ctx.metrics.set_repl_reclaim_pass(self.scanned, self.materialized);
        tracing::info!(
            node = observe::node(),
            active_before = self.active_before,
            scanned = self.scanned,
            materialized = self.materialized,
            announced = self.announced,
            deferred = self.deferred,
            active_after = ctx.state.active_count() as u64,
            duration_ms = ctx.clock.now_ms().saturating_sub(self.start_ms),
            "reboot reclaim"
        );
    }
}

/// **Bulk reclaim, first pass** (ADR-0014, ADR-0055 §8), for the own call
/// `call_ref`: make it resident and park it, nothing armed, so nothing of it
/// leaves the node; a call with an INVITE to serve, or one its backup wrote,
/// is written once ([`announce_reclaim`]), so the backup's takeover copy of
/// it meets that write and stands down on it when the write covers it
/// (ADR-0047 D7): not when the copy wrote after this node's pull, nor while
/// it holds a request of its own open. The pass runs on bootstrap
/// completion, whether or not the node's own endpoint reads ready; the
/// parked calls are armed once it does ([`Arming`]).
///
/// The router loop runs the step, which waits for nothing: the call's lock is
/// tried, then the body is read once, and what is parked is what was read. A
/// call whose lock a turn holds, and an ended or unrecoverable body, whose
/// discharge waits on its write's replication, is parked on a turn of its own
/// queue ([`deferred`]) and returned, to be armed only by a turn queued behind
/// that park. Those calls count in neither `materialized` nor `announced`. So
/// is a call whose park panicked here: the panic costs the pass nothing else.
/// A body gone from the store, or whose TTL ran out, is not re-served and
/// counts in nothing; a call already live is left as it is.
pub(in crate::router) fn park_one(
    ctx: &Arc<RouterCtx>,
    call_ref: &str,
    tally: &mut ParkTally,
) -> Option<Deferral> {
    ctx.router_pulse.turning();
    let mut taken = None;
    let parking = || park_now(ctx, call_ref, tally, &mut taken);
    match catch_unwind(AssertUnwindSafe(parking)) {
        Ok(deferral) => deferral,
        Err(_) => park_again(ctx, call_ref, taken).then(|| {
            tally.deferred += 1;
            Deferral { call_ref: call_ref.to_string(), scanned: None }
        }),
    }
}

/// [`park_one`] past its panic boundary. The call's lock is left in `taken`,
/// so a park that panics is recovered under it.
fn park_now(
    ctx: &Arc<RouterCtx>,
    call_ref: &str,
    tally: &mut ParkTally,
    taken: &mut Option<Taken>,
) -> Option<Deferral> {
    let absent = || !ctx.state.contains(call_ref);
    *taken = ctx.state.try_lock(call_ref).map(|_guard| Taken { _guard, absent: absent() });
    let (mut copy, skew) = ctx.state.own_record(call_ref)?;
    tally.scanned += 1;
    if taken.as_ref().is_some_and(|taken| !taken.absent) {
        return None;
    }
    reanchor(&mut copy.call, skew);
    let now_ms = ctx.clock.now_ms();
    let ends = ends_on_its_turn(&copy.call, now_ms);
    if ends || taken.is_none() {
        *taken = None;
        if !deferred::offer_park(ctx, call_ref) {
            return None;
        }
        tally.deferred += 1;
        let call_ref = call_ref.to_string();
        return Some(Deferral { scanned: (!ends).then_some(copy.call), call_ref });
    }
    ctx.turn_probe.shared_step(&ctx.config.self_ordinal, SharedStep::Park(call_ref));
    owe_unrecorded_admit(&mut copy.call);
    if let Materialised::Parked(call) = place_parked(ctx, copy, now_ms) {
        tally.materialized += 1;
        tally.announced += u64::from(announce_reclaim(ctx, call));
    }
    None
}

/// A call the bulk park deferred to a turn of its own queue.
pub(in crate::router) struct Deferral {
    pub(in crate::router) call_ref: String,
    /// The body the pass scanned, for a call deferred because a turn held its
    /// lock; `None` for an ended or unrecoverable body, or a park that
    /// panicked.
    pub(in crate::router) scanned: Option<Call>,
}

/// Whether the scanned `call` ends on its park: over for this node
/// ([`over_for_its_primary`]), or a record that does not serve a copy at
/// `now_ms` ([`record_reads`]).
fn ends_on_its_turn(call: &Call, now_ms: i64) -> bool {
    over_for_its_primary(call) || record_reads(call, now_ms).is_err()
}

/// How a batch of the arming pass ended.
pub(in crate::router) enum BatchEnd {
    /// Calls of the cohort are left to arm.
    More,
    /// The cohort is armed.
    Done,
    /// The node's own endpoint does not read ready: the pass stops.
    NotReady,
}

/// The keepalive smoothing of a bulk cohort whose largest past-due gap is
/// `l_max` ms, read at `now_ms`; none under a probe that keeps their schedule.
pub(super) fn smoothing(ctx: &RouterCtx, now_ms: i64, l_max: i64) -> Option<Smoothing> {
    (!ctx.turn_probe.keeps_probe_schedule()).then(|| Smoothing {
        now_ms,
        l_max,
        speedup: ctx.replica.keepalive_catchup_speedup.max(1),
        cap_ms: ctx.replica.max_catchup_window_sec.map(|s| s.saturating_mul(1000)),
    })
}

/// **Bulk reclaim, second pass**: arm every parked call once the node's own
/// endpoint reads ready (ADR-0055 §8, `router::readmission`) — its timers
/// re-armed, its transactions seeded, an undecided call asked again (ADR-0047 D4).
/// The cohort is the calls parked as the pass starts; the pass arms them a
/// batch at a time ([`arm_batch`](Self::arm_batch)). A call armed meanwhile,
/// by an event of its own, or gone, is passed over.
///
/// **Keepalive smoothing (ADR-0014, performance-only).** Many keepalive timers in
/// a just-rehydrated partition are past-due; firing them all at once floods the
/// node with a synchronized OPTIONS burst. So we stagger the past-due keepalives
/// oldest-first: with `L = now - fire_at` the overdue gap and `L_max` the largest
/// over the batch, a keepalive's new `fire_at` is `now + (L_max - L)/speedup`, so
/// the most-overdue (most at-risk of a UAC keepalive timeout) fires first and the
/// backlog drains over `L_max/speedup`, bounded to `speedup`× the normal cadence
/// (optionally capped by `max_catchup_window_sec`). After the burst each call
/// re-arms `+interval`, naturally re-spreading load. This is **load management
/// only** — `(p,b)` reconciliation makes any incidental keepalive overlap
/// non-corrupting, so there is no settle/handback floor. `fire_at` is pre-computed
/// here, in the reclaim handler — never inside the timer driver (CLAUDE.md).
///
/// The pass waits on no call's lock: a parked call whose lock a turn holds,
/// and every call of `deferred` (the parks [`park_one`] deferred, which may
/// not have run yet), is armed by a turn queued on its own queue, its
/// smoothing read when that turn runs. `L_max` spans the deferred calls not
/// parked yet too, read on the bodies the park scanned (`unparked`), and is
/// read once, as the pass starts; each batch smooths from its own instant.
///
/// The pass arms a call only while the node's own endpoint reads ready: once
/// it does not, the pass stops ([`stop`](Self::stop)), and the calls not armed
/// yet stay parked until the gate releases their arming again. A call whose
/// arming panics here is armed on its own queue
/// ([`panicked_restore`](super::panicked_restore)).
pub(in crate::router) struct Arming {
    /// The cohort's calls still to arm, the deferred ones left out.
    cohort: std::vec::IntoIter<String>,
    deferred: Vec<String>,
    /// The node's own endpoint as its membership shows it; `None` when the
    /// membership does not show it.
    ready: Option<watch::Receiver<bool>>,
    l_max: i64,
    start_ms: i64,
    armed: u64,
    queued: u64,
}

impl Arming {
    /// The arming of every call parked now and of the `deferred` parks.
    pub(in crate::router) fn start<'a>(
        ctx: &RouterCtx,
        deferred: Vec<String>,
        unparked: impl IntoIterator<Item = &'a Call>,
    ) -> Self {
        let start_ms = ctx.clock.now_ms();
        let beat = || ctx.router_pulse.turning();
        let parked = ctx.state.parked();
        let resident: Vec<Arc<Call>> =
            parked.iter().filter_map(|r| ctx.state.resident(r)).collect();
        let unparked = unparked.into_iter().filter(|c| !ctx.state.is_parked(&c.call_ref));
        let l_max = largest_keepalive_gap(resident.iter().map(Arc::as_ref), start_ms, &beat)
            .max(largest_keepalive_gap(unparked, start_ms, &beat));
        let later: HashSet<&str> = deferred.iter().map(String::as_str).collect();
        let cohort: Vec<String> =
            parked.iter().filter(|r| !later.contains(r.as_str())).cloned().collect();
        Self {
            cohort: cohort.into_iter(),
            deferred,
            ready: ctx.readiness.own_endpoint_ready(),
            l_max,
            start_ms,
            armed: 0,
            queued: 0,
        }
    }

    /// Arm up to `batch` calls of the cohort, each while the node's own
    /// endpoint reads ready, as a deferred arming reads it.
    pub(in crate::router) async fn arm_batch(
        &mut self,
        ctx: &Arc<RouterCtx>,
        batch: usize,
    ) -> BatchEnd {
        let smoothing = smoothing(ctx, ctx.clock.now_ms(), self.l_max);
        for _ in 0..batch {
            if !self.ready.as_ref().is_none_or(|ready| *ready.borrow()) {
                return BatchEnd::NotReady;
            }
            let Some(call_ref) = self.cohort.next() else { break };
            ctx.router_pulse.turning();
            let Some(_guard) = ctx.state.try_lock(&call_ref) else {
                self.queued += u64::from(deferred::offer_arm(ctx, &call_ref, self.l_max));
                continue;
            };
            match AssertUnwindSafe(arm_one(ctx, &call_ref, smoothing)).catch_unwind().await {
                Ok(armed) => self.armed += u64::from(armed),
                Err(_) => self.queued += u64::from(arm_again(ctx, &call_ref, self.l_max)),
            }
        }
        match self.cohort.as_slice().is_empty() {
            true => BatchEnd::Done,
            false => BatchEnd::More,
        }
    }

    /// End the pass before its cohort is armed, the node's own endpoint no
    /// longer reading ready: the calls not armed yet stay parked. Returns the
    /// deferred parks, whose arming is not queued.
    pub(in crate::router) fn stop(self, ctx: &RouterCtx) -> Vec<String> {
        tracing::info!(
            node = observe::node(),
            armed = self.armed,
            queued = self.queued,
            left = self.cohort.len(),
            duration_ms = ctx.clock.now_ms().saturating_sub(self.start_ms),
            "reclaimed calls' arming stopped: own endpoint no longer reads ready"
        );
        self.deferred
    }

    /// Queue the arming of each deferred park and log the pass. Returns, for
    /// each, whether its arming was queued: one discarded met a released
    /// queue.
    pub(in crate::router) fn finish(mut self, ctx: &Arc<RouterCtx>) -> Vec<(String, bool)> {
        let l_max = self.l_max;
        let arming: Vec<(String, bool)> = std::mem::take(&mut self.deferred)
            .into_iter()
            .map(|r| {
                let queued = deferred::offer_arm(ctx, &r, l_max);
                (r, queued)
            })
            .collect();
        self.queued += arming.iter().filter(|(_, q)| *q).count() as u64;
        tracing::info!(
            node = observe::node(),
            armed = self.armed,
            queued = self.queued,
            l_max_ms = l_max,
            duration_ms = ctx.clock.now_ms().saturating_sub(self.start_ms),
            "reclaimed calls armed"
        );
        arming
    }
}

/// Arm the parked `call_ref`, its lock held, and have it settled on a turn of
/// its own while undecided; `false` when it is not parked.
async fn arm_one(ctx: &Arc<RouterCtx>, call_ref: &str, smoothing: Option<Smoothing>) -> bool {
    let Some((call, seeded)) = arm(ctx, call_ref, smoothing).await else { return false };
    if let Some(seeded) = seeded.filter(|_| is_undecided(&call)) {
        settle_off_the_loop(ctx, call_ref, call, seeded);
    }
    true
}

/// `L_max`: the largest past-due keepalive gap across `calls`, read on
/// deadlines already in this node's clock frame (each was re-anchored when it
/// was parked). `beat` runs once per call.
fn largest_keepalive_gap<'a>(
    calls: impl IntoIterator<Item = &'a Call>,
    now_ms: i64,
    beat: &dyn Fn(),
) -> i64 {
    let mut l_max = 0;
    for call in calls {
        beat();
        let gap = call
            .timers
            .iter()
            .filter(|t| *t.timer_type() == TimerType::Keepalive)
            .map(|t| now_ms.saturating_sub(t.fire_at).max(0))
            .max()
            .unwrap_or(0);
        l_max = l_max.max(gap);
    }
    l_max
}

/// Reclaim one call of this node's `pri:{self}` partition into the live map
/// under its per-call lock (ADR-0011 X11), armed at once: a straggler. It has
/// no message to serve: a call with an INVITE transaction to serve, or one its
/// backup wrote, is announced ([`announce_reclaim`]), and a call still
/// undecided then has its decision asked again (ADR-0047 D4).
/// Returns `true` iff this pass did the work — freshly materialised, or a
/// deferred terminal discharged; `false` for a call already resident
/// (idempotent re-pass) or gone from the store.
pub(super) async fn reclaim_into_live(ctx: &Arc<RouterCtx>, call_ref: &str) -> bool {
    let _guard = ctx.state.lock(call_ref).await;
    match materialise(ctx, call_ref, Origin::Reclaim).await {
        Materialised::Served { call, seeded } => {
            // The write goes first: a takeover copy asking the same decision
            // stands down on it (ADR-0047 D7).
            announce_reclaim(ctx, call.clone());
            if let Some(seeded) = seeded.filter(|_| is_undecided(&call)) {
                settle_undecided(ctx, call_ref, call, seeded).await;
            }
            true
        }
        Materialised::Refused(Reason::Terminated | Reason::Unrecoverable) => true,
        _ => false,
    }
}

/// Write the reclaimed `call` once when the backup may hold a takeover copy of
/// it: the call has an INVITE transaction to serve, or the backup wrote it as
/// its acting owner (its `b` is past zero). This node serving the call again is
/// the change the write records, one `p` increment, and it reaches the
/// backup's Element as the primary's write, where a takeover copy of the call
/// stands down on it (ADR-0047 D7). Every reclaim path writes it, the bulk
/// pass, a straggler and an on-demand reclaim alike, and a meeting that finds
/// the copy beside the reclaimed call ([`super::meet_live`]). A quiet call the backup
/// never wrote has no copy and is not written, so the reclaim of a large
/// partition stays write-free for those. A write the backup stored past the
/// live copy is not written over ([`write_or_meet`]). Whether it wrote.
pub(in crate::router) fn announce_reclaim(ctx: &Arc<RouterCtx>, call: Call) -> bool {
    let backup_wrote = ctx
        .state
        .peek_enveloped(&call.call_ref)
        .and_then(|held| held.topology)
        .is_some_and(|topology| topology.bak_gen > 0);
    (backup_wrote || may_be_taken_over_for_an_invite(&call)) && announced(ctx, call)
}

/// Write the resident `call`, its lock held, carrying the body `measured`
/// built, unless its backup's stored write, its ending included, is past the
/// live copy ([`write_unless_backup_wrote`]). The two then meet ahead of the
/// call's next turn ([`super::meet_ahead`]), or on one asked for here
/// ([`ReplCommand::ReclaimCall`]), which the readmission gate may hold. `Ok`
/// says whether the write was logged.
///
/// [`write_unless_backup_wrote`]: crate::store::CallState::write_unless_backup_wrote
pub(in crate::router) fn write_or_meet(
    ctx: &RouterCtx,
    call: impl Into<Arc<Call>>,
    measured: Option<Measured>,
) -> Result<bool, StoreError> {
    let call = call.into();
    let written = ctx.state.write_unless_backup_wrote(Arc::clone(&call), measured);
    if written.is_err() {
        let call_ref = &call.call_ref;
        tracing::info!(
            node = observe::node(),
            call_ref,
            "a write of the call gives way to the one its backup made meanwhile"
        );
        if let Some(fence) = &ctx.thaw {
            fence.overtaken(call_ref);
        }
        if let Some(router) = &ctx.repl_tx {
            let _ = router.send(ReplCommand::ReclaimCall(call_ref.clone()));
        }
    }
    written
}

/// Write the reclaimed `call` ([`write_or_meet`]). Whether it wrote.
fn announced(ctx: &RouterCtx, call: Call) -> bool {
    write_or_meet(ctx, call, None).is_ok()
}

/// Write `call_ref` once on its own turn after this node caught up with its
/// backup, when it has an INVITE transaction to serve and the backup wrote
/// none of it: the backup may have taken it over and written nothing, and the
/// write stands its copy down (ADR-0047 D7, ADR-0045 item 12). A call the
/// backup wrote met its copy on an earlier turn of its queue, and the meeting
/// wrote it; one whose stored record holds a backup write past the live copy
/// waits for that meeting, which the readmission gate may hold past the
/// catch-up, and is not written over it. Whether it wrote.
pub(in crate::router) fn announce_caught_up(ctx: &Arc<RouterCtx>, call_ref: &str) -> bool {
    let live = ctx.state.peek_enveloped(call_ref).and_then(|held| held.topology);
    let live_bak_gen = live.map_or(0, |topology| topology.bak_gen);
    let Some(call) = ctx.state.peek(call_ref) else { return false };
    if live_bak_gen > 0 || !may_be_taken_over_for_an_invite(&call) {
        return false;
    }
    announced(ctx, call)
}

#[cfg(test)]
mod batch_tests;
#[cfg(test)]
pub(super) mod bench;
#[cfg(test)]
mod deferral_tests;
#[cfg(test)]
mod deferred_copy_tests;
#[cfg(test)]
mod ended_under_the_park_tests;
#[cfg(test)]
mod ended_under_the_park_unanswered_tests;
#[cfg(test)]
mod ended_while_parked_tests;
#[cfg(test)]
mod gate_tests;
#[cfg(test)]
mod lost_cancel_tests;
#[cfg(test)]
mod panicked_discharge_tests;
#[cfg(test)]
mod panicked_restore_tests;
#[cfg(test)]
mod panicked_while_parked_tests;
#[cfg(test)]
mod park_ahead_tests;
#[cfg(test)]
mod parked_admit_number_tests;
#[cfg(test)]
mod parked_copy_tests;
#[cfg(test)]
mod settled_behind_the_thaw_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod unparkable_tests;
