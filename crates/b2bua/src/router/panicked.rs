//! A turn that panics (ADR-0020 X6): its result is gone, and the reaper's
//! verdict ends the call from its safepoint. What the transaction layer made
//! true of the event the turn held stands all the same, so it is written on
//! the safepoint first ([`super::tripped_event`]), as a turn past a per-call
//! cap has it written (ADR-0057 §4), with the release of the limiter key the
//! turn may have counted, and what the layer holds for the turn
//! is released, no outbox entry being left to do it. A new call the turn never
//! wrote has no record to end, so its caller is refused here. A record the
//! turn wrote ended, or stating the caller's rejection, is left to the verdict
//! ([`super::cut_short`]). The panic then goes on to the call's worker, which
//! counts and reports it.

use std::any::Any;
use std::panic::{resume_unwind, AssertUnwindSafe};
use std::sync::Arc;

use b2bua_sdk::event::CallEvent;
use call::CallModelState;
use futures_util::FutureExt;
use sip_message::SipMessage;

use super::admit;
use super::commit::{commit_safepoint, fenced, release_untaken};
use super::materialise::names_caller_invite;
use super::responses::build_unborn_503;
use super::RouterCtx;
use crate::effects::HandlerResult;
use crate::store::TurnGuard;

/// The turn that panicked.
#[derive(Clone, Copy)]
pub(super) struct Failed<'a> {
    pub(super) call_ref: Option<&'a str>,
    pub(super) event: &'a CallEvent,
    /// The turn held the admission of a new call: its event is that call's
    /// initial INVITE, and no other node answers it.
    pub(super) new_call: bool,
}

/// Settle the event of `failed`, whose turn unwound with `panic`, dropping
/// the per-call lock it held, then let the panic go on: a panic of the
/// settling itself leaves the record as it stands and replaces nothing.
pub(super) async fn settle_and_resume(
    ctx: &Arc<RouterCtx>,
    failed: Failed<'_>,
    panic: Box<dyn Any + Send>,
) {
    let Failed { call_ref, event, .. } = failed;
    if let Some(call_ref) = call_ref {
        let settling = async {
            settle(ctx, call_ref, event).await;
            refuse_the_unwritten(ctx, failed).await;
        };
        if AssertUnwindSafe(settling).catch_unwind().await.is_err() {
            tracing::error!(call_ref, "settling the event of a panicked turn panicked too");
        }
    }
    release_untaken(ctx, event).await;
    resume_unwind(panic)
}

/// Answer the initial INVITE of `failed`, admitted as a new call its turn
/// never wrote, the bare 503 (ADR-0022): no call is resident, or the one
/// that is opened on another INVITE. A transaction that sent its final, the
/// turn's or the 487 of a CANCEL, sends no second one.
pub(super) async fn refuse_the_unwritten(ctx: &RouterCtx, failed: Failed<'_>) {
    let Failed { call_ref: Some(call_ref), event, new_call: true } = failed else { return };
    let CallEvent::Sip { message, src, home, .. } = event else { return };
    let SipMessage::Request(req) = message.as_ref() else { return };
    if ctx.state.resident(call_ref).is_some_and(|call| names_caller_invite(&call, req)) {
        return;
    }
    let minted = ctx.stateless_tagger.for_request(req);
    let advertised = &ctx.config.minted_final_advertisement;
    let Ok(resp) = build_unborn_503(req, minted, advertised) else { return };
    admit::send(&ctx.txn, resp, req, (*src, *home)).await;
}

/// [`settle_held`] under the call's lock, taken here.
async fn settle(ctx: &Arc<RouterCtx>, call_ref: &str, event: &CallEvent) {
    let guard = ctx.state.lock(call_ref).await;
    settle_held(ctx, &guard, event, &"the safepoint of a turn that panicked").await;
}

/// Write on `call_ref`'s resident record, its lock held and when it changes
/// it, what the transaction layer made true of `event`, and that the call owes
/// the release of its limiter key ([`settled`]); the write takes both to the
/// backup. `label` names the write.
pub(super) async fn settle_held(
    ctx: &Arc<RouterCtx>,
    guard: &TurnGuard,
    event: &CallEvent,
    label: &'static &'static str,
) {
    let call_ref = guard.call_ref();
    if fenced(ctx, call_ref) {
        return;
    }
    let now_ms = ctx.clock.now_ms();
    if let Some(settled) = settled(ctx, call_ref, event, now_ms) {
        commit_safepoint(ctx, guard, settled, now_ms, label).await;
    }
}

/// The resident record of the live `call_ref` with `event` settled at `now_ms`
/// and the release of its limiter key owed, which the lost turn may have
/// counted; `None` when that changes nothing. The live copy owes the release
/// before the event is settled, which may panic too.
fn settled(
    ctx: &RouterCtx,
    call_ref: &str,
    event: &CallEvent,
    now_ms: i64,
) -> Option<HandlerResult> {
    let safepoint = ctx.state.peek(call_ref)?;
    if safepoint.state == CallModelState::Terminated {
        return None;
    }
    let mut owing = safepoint.clone();
    owing.limiter.owe_release();
    ctx.state.update_quiet(owing.clone());
    let mut settled = HandlerResult::new(owing);
    super::tripped_event::settle(&mut settled, event, now_ms);
    (settled.call != safepoint).then_some(settled)
}

#[cfg(test)]
mod owing_tests;
#[cfg(test)]
mod settling_tests;
