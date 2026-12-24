//! A bulk reclaim's step that panicked on one call, its lock still held by the
//! pass (ADR-0051 §5): the pass goes on, and the step is queued
//! once on the call's own queue ([`deferred`]), where a second panic is a
//! turn's, which the reaper hears (ADR-0020 X6). The call is left there as the
//! step finds a call it has not met, so the step runs whole.

use std::sync::Arc;

use call::CallModelState;

use super::super::RouterCtx;
use super::deferred;
use crate::dispatch::HandlerFailure;
use crate::store::CallGuard;

/// The lock a park took on its call.
pub(super) struct Taken {
    pub(super) _guard: CallGuard,
    /// The call was not resident as the lock was taken.
    pub(super) absent: bool,
}

/// Queue the park of `call_ref`, which the pass's panicked with `taken`;
/// whether it was queued. A call that park made resident is parked, for the
/// queued park to announce and the arming to arm, before a turn waiting for
/// the lock meets it.
pub(super) fn park_again(ctx: &Arc<RouterCtx>, call_ref: &str, taken: Option<Taken>) -> bool {
    ctx.metrics.bump_handler_panic();
    tracing::error!(call_ref, "the park of a reclaimed call panicked: its own queue takes it");
    if taken.as_ref().is_some_and(|taken| taken.absent) && ctx.state.contains(call_ref) {
        ctx.state.park(call_ref);
    }
    let queued = deferred::offer_park(ctx, call_ref);
    drop(taken);
    queued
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
