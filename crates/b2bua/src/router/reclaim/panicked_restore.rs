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

use super::super::commit::Steps;
use super::super::cut_short::stored::{cdr_written, refuse_undecided, release_stored};
use super::super::materialise::{materialise, over_for_its_primary, Materialised, Origin};
use super::super::restore_hygiene::reanchor;
use super::super::undecided::owe_unrecorded_admit;
use super::super::RouterCtx;
use super::bulk::announce_reclaim;
use super::deferred;
use crate::dispatch::HandlerFailure;
use crate::store::{CallGuard, CallTopology, Enveloped};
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
/// it panicked, for the second to announce; `false` for a call that is over for
/// this node ([`over_for_its_primary`]), which leaves nothing to park.
pub(super) fn leave_for_the_second_try(ctx: &RouterCtx, call_ref: &str) -> bool {
    match ctx.state.peek(call_ref) {
        Some(call) if over_for_its_primary(&call) => false,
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
    if !over_for_its_primary(&stored.call) && backup_writes(stored.topology) <= backup_writes(live)
    {
        announce_reclaim(ctx, call);
    }
}

/// End the stored call `call_ref`, whose park panicked twice or panicked as it
/// ended the call, off the wire under its lock ([`release_stored`]), the
/// caller of an undecided one refused first ([`refuse_undecided`]). The
/// delete reaches its backup, whose takeover copy stands down or plays on
/// until it is quiesced ([`stand_down`](super::super::stand_down)). A copy
/// here whose record is gone had its end written, CDR included; one whose
/// record's read panics stands for that record. A read that panics with no
/// copy here leaves no body to end: the record is left to its TTL, its CDR
/// counted lost.
pub(super) async fn end_unparkable(ctx: &Arc<RouterCtx>, call_ref: &str) {
    tracing::error!(call_ref, "a stored call that cannot be parked is ended");
    let now_ms = ctx.clock.now_ms();
    let mut steps = Steps::default();
    let mut stored = None;
    let read = steps.run(async { stored = own_stored(ctx, call_ref).await }).await;
    let (body, written) = match stored {
        Some(body) => {
            let written = cdr_written(ctx, &body.call);
            (Some(body), written)
        }
        None => (ctx.state.peek_enveloped(call_ref), read),
    };
    if let Some(body) = body {
        if !written {
            refuse_undecided(ctx, &body.call, now_ms, &mut steps).await;
        }
        release_stored(ctx, &body, written, now_ms, &mut steps).await;
    } else if !read {
        ctx.metrics.bump_repl_terminal_lost();
    }
    steps.close(ctx, call_ref, "the ending of a stored call that cannot be parked");
}

/// The body stored for `call_ref`, its instants in this node's frame, owing
/// the limiter release its record may not state.
async fn own_stored(ctx: &RouterCtx, call_ref: &str) -> Option<Enveloped> {
    ctx.turn_probe.shared_step(&ctx.config.self_ordinal, SharedStep::Unparkable(call_ref));
    let (mut body, skew) = ctx.state.peek_reclaimable_raw(call_ref).await?;
    reanchor(&mut body.call, skew);
    owe_unrecorded_admit(&mut body.call);
    Some(body)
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
