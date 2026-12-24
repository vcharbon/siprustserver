//! A bulk reclaim's step that panicked on one call, its lock still held by the
//! pass (ADR-0051 §5): the pass goes on, and the step is queued
//! once on the call's own queue ([`deferred`]). The call is left there as the
//! step finds a call it has not met, so the step runs whole. A second panic of
//! an arming is a turn's, which the reaper hears (ADR-0020 X6). A second panic
//! of a park ends the stored call off the wire ([`end_unparkable`]): its body
//! panics whenever it is parked.

use std::panic::AssertUnwindSafe;
use std::sync::Arc;

use call::{Call, CallModelState};
use futures_util::FutureExt;

use super::super::materialise::{materialise, Materialised, Origin};
use super::super::restore_hygiene::reanchor;
use super::super::undecided::owe_unrecorded_admit;
use super::super::RouterCtx;
use super::bulk::announce_reclaim;
use super::deferred;
use super::reap::panicked::{caught, release, release_copy, release_evicted};
use crate::dispatch::HandlerFailure;
use crate::store::{CallGuard, CallTopology, MaterialiseOrigin};
use crate::turn_probe::SharedStep;

/// The lock a park took on its call.
pub(super) struct Taken {
    pub(super) _guard: CallGuard,
    /// The call was not resident as the lock was taken.
    pub(super) absent: bool,
}

/// Which try of a call's park a turn takes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Try {
    First,
    Second,
}

/// Queue the park of `call_ref`, which the pass's panicked with `taken`;
/// whether it was queued. A call that park made resident is parked, for the
/// queued park to announce and the arming to arm, before a turn waiting for
/// the lock meets it.
pub(super) fn park_again(ctx: &Arc<RouterCtx>, call_ref: &str, taken: Option<Taken>) -> bool {
    count(ctx, call_ref);
    if taken.as_ref().is_some_and(|taken| taken.absent) && ctx.state.contains(call_ref) {
        ctx.state.park(call_ref);
    }
    let queued = deferred::offer_park_again(ctx, call_ref);
    drop(taken);
    queued
}

fn count(ctx: &RouterCtx, call_ref: &str) {
    ctx.metrics.bump_handler_panic();
    tracing::error!(call_ref, "the park of a reclaimed call panicked");
}

/// Park `call_ref`, its lock held, at its `nth` try; `false` when it
/// panicked, counted. A second try that finds the call parked announces it
/// ([`announce_placed`]): the first may have panicked before it did.
pub(super) async fn park_behind_a_boundary(ctx: &Arc<RouterCtx>, call_ref: &str, nth: Try) -> bool {
    let parking = async {
        match materialise(ctx, call_ref, Origin::Park).await {
            Materialised::Parked(call) => _ = announce_reclaim(ctx, call),
            Materialised::Resident(call) if nth == Try::Second && ctx.state.is_parked(call_ref) => {
                announce_placed(ctx, call).await
            }
            _ => {}
        }
    };
    let parked = AssertUnwindSafe(parking).catch_unwind().await.is_ok();
    if !parked {
        count(ctx, call_ref);
    }
    parked
}

/// Park `call_ref`, which a first try on its queue may have made resident as
/// it panicked, for the second to announce; `false` when that try ended the
/// call, which leaves nothing to park.
pub(super) fn leave_for_the_second_try(ctx: &RouterCtx, call_ref: &str) -> bool {
    match ctx.state.model_state(call_ref) {
        Some(CallModelState::Terminated) => false,
        None => true,
        Some(_) => {
            ctx.state.park(call_ref);
            true
        }
    }
}

/// Announce the parked `call` ([`announce_reclaim`]) while the stored record
/// is the one it was parked from: one its backup wrote past it, or ended, is
/// the meeting's to take, and is not written over.
async fn announce_placed(ctx: &Arc<RouterCtx>, call: Call) {
    let backup_writes = |placed: Option<CallTopology>| placed.map_or(0, |t| t.bak_gen);
    let Some((stored, _)) = ctx.state.peek_reclaimable_raw(&call.call_ref).await else { return };
    let live = ctx.state.peek_enveloped(&call.call_ref).and_then(|held| held.topology);
    if stored.call.state == CallModelState::Active
        && backup_writes(stored.topology) <= backup_writes(live)
    {
        announce_reclaim(ctx, call);
    }
}

/// End the stored call `call_ref`, whose park panicked twice or panicked as it
/// ended the call, off the wire under its lock: its CDR written, its limiter
/// key and relay session released, its record deleted ([`release`]). The
/// delete reaches its backup, whose takeover copy stands down or plays on
/// until it is quiesced ([`stand_down`](super::super::stand_down)). A copy
/// here whose record is gone had its end written, CDR included: it is released
/// alone. A record whose read panics too holds no body to end and is left to
/// its TTL.
pub(super) async fn end_unparkable(ctx: &Arc<RouterCtx>, call_ref: &str) {
    let probe = |step| ctx.turn_probe.shared_step(&ctx.config.self_ordinal, step);
    let reading = async {
        probe(SharedStep::Unparkable(call_ref));
        let (mut copy, skew) = ctx.state.peek_reclaimable_raw(call_ref).await?;
        reanchor(&mut copy.call, skew);
        owe_unrecorded_admit(&mut copy.call);
        probe(SharedStep::Insert(call_ref));
        ctx.state.materialize_if_absent(copy.clone(), MaterialiseOrigin::Reclaim);
        Some(copy.call)
    };
    tracing::error!(call_ref, "a stored call that cannot be parked is ended");
    if let Some(body) = caught(ctx, call_ref, reading).await.flatten() {
        release(ctx, call_ref, &body, ctx.clock.now_ms()).await;
    } else if let Some(ended) = ctx.state.resident(call_ref) {
        release_evicted(ctx, &ended).await;
        release_copy(ctx, call_ref).await;
    }
}

/// Queue the arming of `call_ref`, which the pass's panicked; whether it was
/// queued. The call is parked again: an arming takes no other. What the first
/// one armed is armed over, each timer under its key and each transaction in
/// place of the one that answered nothing. One the panicked step ended is left
/// to the reaper's verdict, which releases it (`super::super::cut_short`), and
/// one it released is gone.
pub(super) fn arm_again(ctx: &Arc<RouterCtx>, call_ref: &str, l_max: i64) -> bool {
    ctx.metrics.bump_handler_panic();
    tracing::error!(call_ref, "the arming of a reclaimed call panicked: its own queue takes it");
    match ctx.state.model_state(call_ref) {
        None => false,
        Some(CallModelState::Terminated) => {
            ctx.reaper.report(call_ref, HandlerFailure::Panicked);
            false
        }
        Some(_) => {
            ctx.state.park(call_ref);
            deferred::offer_arm(ctx, call_ref, l_max)
        }
    }
}

#[cfg(test)]
mod tests;
