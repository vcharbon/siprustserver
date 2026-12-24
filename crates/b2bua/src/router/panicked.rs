//! A turn that panics (ADR-0020 X6): its result is gone, and the reaper's
//! verdict ends the call from its safepoint. What the transaction layer made
//! true of the event the turn held stands all the same, so it is written on
//! the safepoint first ([`super::tripped_event`]), as a turn past a per-call
//! cap has it written (ADR-0057 §4), with the release of the limiter key the
//! turn may have counted, and what the layer holds for the turn
//! is released, no outbox entry being left to do it. The panic then goes on
//! to the call's worker, which counts and reports it.

use std::any::Any;
use std::panic::{resume_unwind, AssertUnwindSafe};
use std::sync::Arc;

use b2bua_sdk::event::CallEvent;
use futures_util::FutureExt;

use super::commit::{commit_safepoint, fenced, release_untaken};
use super::RouterCtx;
use crate::effects::HandlerResult;

/// Settle `event`, whose turn on `call_ref` unwound with `panic`, dropping
/// the per-call lock it held, then let the panic go on: a panic of the
/// settling itself leaves the record as it stands and replaces nothing.
pub(super) async fn settle_and_resume(
    ctx: &Arc<RouterCtx>,
    call_ref: Option<&str>,
    event: &CallEvent,
    panic: Box<dyn Any + Send>,
) {
    if let Some(call_ref) = call_ref {
        let settling = AssertUnwindSafe(settle(ctx, call_ref, event)).catch_unwind();
        if settling.await.is_err() {
            tracing::error!(call_ref, "settling the event of a panicked turn panicked too");
        }
    }
    release_untaken(ctx, event).await;
    resume_unwind(panic)
}

/// Write on `call_ref`'s resident record, when it changes it, what the
/// transaction layer made true of `event`, and that the call owes the release
/// of its limiter key, which the lost turn may have counted.
async fn settle(ctx: &Arc<RouterCtx>, call_ref: &str, event: &CallEvent) {
    let _guard = ctx.state.lock(call_ref).await;
    if fenced(ctx, call_ref) {
        return;
    }
    let Some(safepoint) = ctx.state.peek(call_ref) else { return };
    let now_ms = ctx.clock.now_ms();
    let mut settled = HandlerResult::new(safepoint.clone());
    settled.call.limiter.owe_release();
    super::tripped_event::settle(&mut settled, event, now_ms);
    if settled.call != safepoint {
        let label = &"the safepoint of a turn that panicked";
        commit_safepoint(ctx, call_ref, settled, now_ms, label).await;
    }
}
