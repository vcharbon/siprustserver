//! The release of a stored call from its body, the call's lock held and no
//! turn of it to come (ADR-0051 §5): one that cannot be parked, or an expired
//! one whose reap panicked. Its delete is read off the body, so none of it
//! needs the call resident.

use std::sync::Arc;

use call::{Call, CallModelState};

use super::super::materialise::seeds_for;
use super::super::placed_seeds;
use super::super::undecided::is_undecided;
use super::super::RouterCtx;
use super::{forced, leave, refuse_unanswered, release_held, write_cdr, ReleaseKind, Steps};
use crate::store::{Enveloped, TurnGuard};

fn ended(state: CallModelState) -> bool {
    state == CallModelState::Terminated
}

/// Whether the CDR of the stored `call` is written: the copy resident here
/// reads ended, which it does behind its CDR, and the body does not. A body
/// stored ended says nothing of its CDR.
pub(in crate::router) fn cdr_written(ctx: &RouterCtx, call: &Call) -> bool {
    ctx.state.model_state(&call.call_ref).is_some_and(ended) && !ended(call.state)
}

/// Release the call `body` holds at `now_ms`, each a step of `steps` whatever
/// panicked before it: its CDR unless `written`, its own when it ended and a
/// forced end's otherwise, counted lost when its write panics; its limiter key
/// and relay session; its delete, here and at its backup; and the copy
/// resident here, if any. `guard` holds the call's lock.
pub(in crate::router) async fn release_stored(
    ctx: &Arc<RouterCtx>,
    guard: &TurnGuard,
    body: &Enveloped,
    written: bool,
    now_ms: i64,
    steps: &mut Steps,
) {
    let call = &body.call;
    let end = if ended(call.state) { |call, _| call } else { forced };
    if !written && !write_cdr(ctx, call, now_ms, end, steps).await {
        ctx.metrics.bump_repl_terminal_lost();
    }
    release_held(ctx, call, steps).await;
    steps.run(async { ctx.state.log_delete_of(body) }).await;
    if ctx.state.contains(&call.call_ref) {
        leave(ctx, guard, ReleaseKind::Terminated, steps).await;
    }
}

/// Refuse, a step of `steps`, the caller of the stored `call` the bare 503
/// (ADR-0022) when it is undecided and she did not CANCEL it: no other node
/// answers her once it is deleted. Her INVITE's transaction, which carries the
/// refusal, is rebuilt from the record unless a copy of hers holds one here.
pub(in crate::router) async fn refuse_undecided(
    ctx: &Arc<RouterCtx>,
    call: &Call,
    now_ms: i64,
    steps: &mut Steps,
) {
    if !is_undecided(call) || call.setup_cancelled {
        return;
    }
    let refusing = async {
        let _ = placed_seeds::seed(ctx, call, seeds_for(call, now_ms)).await;
        refuse_unanswered(ctx, call).await;
    };
    steps.run(refusing).await;
}
