//! The acting-backup self-release (ADR-0014): the transaction layer reports
//! the last transaction of a takeover copy cleared, and the copy is shed — the
//! `bak:` replica and the reverse-flushed deltas remain. The notice is a turn
//! of the call's own queue, so the turns of the messages that cleared those
//! transactions run first (ADR-0010 X2): a response still queued is served by
//! the copy, never by a second takeover after the shed. A copy that holds the
//! end of a call whose primary departed or reads dead — the call ending, or a
//! 2xx awaiting its ACK — is never shed: no other node runs those deadlines
//! (ADR-0055 §5). The copy discharges the call once it ends; under a primary
//! read dead it releases the call's limiter key at its end and leaves the CDR
//! to the primary's departure ([`super::dead_verdict`]). Nor is a copy that
//! awaits the answer to a request it sent off the call's turn: the answer
//! comes back to it alone.

use std::sync::Arc;

use super::dead_verdict::primary_read_dead;
use super::departure::primary_departed;
use super::release::{release_call, release_orphan, ReleaseKind};
use super::RouterCtx;
use crate::store::TurnGuard;
use b2bua_sdk::event::CallEvent;

/// The topic of the self-release notice, an internal event the router raises
/// itself and its turn consumes before any rule reads it.
pub(super) const TOPIC: &str = "takeover-self-release";

/// The self-release notice of `call_ref`: the transaction layer reports the
/// last transaction of the call it watches cleared.
pub(super) fn notice(call_ref: String) -> CallEvent {
    CallEvent::InternalEvent {
        call_ref,
        topic: TOPIC.to_string(),
        outcome: String::new(),
        payload: serde_json::Value::Null,
        body: Vec::new(),
        incarnation: None,
    }
}

/// Whether `event` is the self-release notice ([`notice`]), and of which call.
pub(super) fn notice_of(event: &CallEvent) -> Option<&str> {
    match event {
        CallEvent::InternalEvent { call_ref, topic, .. } if topic == TOPIC => Some(call_ref),
        _ => None,
    }
}

/// The self-release turn of `call_ref`. Re-checked under the per-call lock,
/// and the guard is held ACROSS the release — dropping it between the re-check
/// and `drop_local` re-opens the double-serve window (ADR-0014): a parked
/// handler could hydrate the still-resident copy unmarked and unwatched and
/// re-insert it after `drop_local`. `release_call` takes no per-call lock
/// itself, so holding the guard across it is deadlock-free.
pub(super) async fn self_release_turn(ctx: &Arc<RouterCtx>, call_ref: &str) {
    let guard = ctx.state.lock(call_ref).await;
    if !ctx.state.is_takeover(call_ref) {
        // Shed between the notice and its turn: this turn's queue is all that
        // is left of the call here.
        if !ctx.state.contains(call_ref) {
            drop(guard);
            release_orphan(ctx, call_ref).await;
        }
        return;
    }
    if ends_for_absent_primary(ctx, call_ref) || awaits_an_answer(ctx, call_ref) {
        return;
    }
    if serving_txns(ctx, call_ref).await != 0 {
        // A transaction opened since the notice, and the layer's watch is
        // one-shot — it was consumed delivering this notice. Re-arm it so the
        // next clear notifies again.
        watch(ctx, call_ref).await;
        return;
    }
    shed(ctx, &guard).await;
}

/// Shed `call_ref`'s takeover copy before a timer of its own runs, when no
/// transaction it serves is left: a copy is resident exactly while one is
/// live (ADR-0014), so its own deadlines — a 2xx ladder's give-up racing the
/// clear of that 2xx's transaction — are its primary's to keep. `true` when the
/// copy was shed and the timer's turn ends here.
pub(super) async fn shed_if_quiesced(ctx: &Arc<RouterCtx>, call_ref: &str) -> bool {
    if !ctx.state.is_takeover(call_ref) {
        return false;
    }
    let guard = ctx.state.lock(call_ref).await;
    if !ctx.state.is_takeover(call_ref)
        || ends_for_absent_primary(ctx, call_ref)
        || awaits_an_answer(ctx, call_ref)
        || serving_txns(ctx, call_ref).await != 0
    {
        return false;
    }
    shed(ctx, &guard).await;
    true
}

/// How many transactions still serve the copy of `call_ref`: those on its
/// books, and those its legs' Call-IDs name that the router has yet to
/// attribute to it (`ingress::attach_arrival`).
async fn serving_txns(ctx: &RouterCtx, call_ref: &str) -> usize {
    let call_ids = legs_call_ids(ctx, call_ref);
    ctx.txn.active_txn_count_for_call(call_ref, &call_ids).await.unwrap_or(0)
}

/// Watch the copy of `call_ref` for the clear of the last transaction that
/// serves it, as [`serving_txns`] counts them: the layer's `CallQuiesced`
/// turns into this module's notice.
pub(super) async fn watch(ctx: &RouterCtx, call_ref: &str) {
    let call_ids = legs_call_ids(ctx, call_ref);
    let _ = ctx.txn.watch_self_release(call_ref, &call_ids).await;
}

/// The Call-ID of every leg of the copy of `call_ref` here; none when no
/// copy is resident.
fn legs_call_ids(ctx: &RouterCtx, call_ref: &str) -> Vec<String> {
    ctx.state.resident(call_ref).map_or_else(Vec::new, |call| {
        std::iter::once(&call.a_leg).chain(&call.b_legs).map(|leg| leg.call_id.clone()).collect()
    })
}

/// Whether the copy of `call_ref` here holds the end of a call whose primary
/// departed or reads dead: the call is ending, or a 2xx it sent awaits the
/// ACK whose absence ends the call (RFC 3261 §13.3.1.4).
fn ends_for_absent_primary(ctx: &RouterCtx, call_ref: &str) -> bool {
    let ends = |c: &call::Call| {
        c.state == call::CallModelState::Terminating
            || c.timers.iter().any(|t| *t.timer_type() == call::TimerType::RepeatGiveUp)
    };
    ctx.state.resident(call_ref).is_some_and(|c| ends(&c))
        && (primary_departed(ctx, call_ref) || primary_read_dead(ctx, call_ref))
}

/// Whether the copy of `call_ref` here awaits the answer to a request it sent
/// off the call's turn: the answer reaches only this node, whose turn takes
/// it, so the copy stays until it did ([`rearm_after_answer`]).
fn awaits_an_answer(ctx: &RouterCtx, call_ref: &str) -> bool {
    ctx.state.resident(call_ref).is_some_and(|c| !c.awaited.is_empty())
}

/// A takeover copy's turn took the last answer it awaited (the copy awaited
/// some before the turn, `after` none): watch its transactions again, so the copy is shed once
/// they clear, at once when none is left.
pub(super) async fn rearm_after_answer(
    ctx: &RouterCtx,
    call_ref: &str,
    awaited_before: bool,
    after: &call::Call,
) {
    if awaited_before && after.awaited.is_empty() && ctx.state.is_takeover(call_ref) {
        watch(ctx, call_ref).await;
    }
}

/// Shed the takeover copy of `call_ref`, under its per-call lock. A takeover
/// copy defers its discharge to the call's primary whatever its state
/// (ADR-0020 X3); a Terminating or Terminated copy re-flushes its terminal
/// state so the primary's reconcile or reclaim has it.
async fn shed(ctx: &Arc<RouterCtx>, guard: &TurnGuard) {
    let call_ref = guard.call_ref();
    if let Some(call) = ctx.state.peek(call_ref) {
        if matches!(
            call.state,
            call::CallModelState::Terminating | call::CallModelState::Terminated
        ) {
            ctx.state.flush(&call);
        }
    }
    release_call(ctx, guard, ReleaseKind::SelfRelease { ended: false }).await;
}
