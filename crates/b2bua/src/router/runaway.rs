//! The teardown of a call that an event the shell served itself, outside the
//! rule chain, took past a limit of its window
//! ([`b2bua_core::rule_chain::message_cap`]): a turn of its own, behind what
//! that event landed. A response the dialog gate dropped unread lands its
//! counts alone ([`count_dropped`]).

use std::sync::Arc;

use b2bua_core::rule_chain::message_cap::{count, runaway_turn, WindowCap};
use b2bua_sdk::event::CallEvent;
use call::{Call, CallModelState};

use super::commit::commit_turn;
use super::RouterCtx;
use crate::turn_scope::TurnScope;

/// Count `event`, a response the dialog gate dropped unread, in the window of
/// `call`, and change nothing else of it: the live copy takes the counts, which
/// ride its next write. Past a limit the call ends. The caller holds the
/// per-call lock.
pub(super) async fn count_dropped(
    ctx: &Arc<RouterCtx>,
    mut call: Call,
    event: &CallEvent,
    now_ms: i64,
    turn: &mut TurnScope,
) {
    let passed = count(&ctx.config, &mut call, event, &mut turn.notes);
    land_counts(ctx, call, passed, now_ms, turn).await;
}

/// Land `call`, which only its window's counts changed, and end it past
/// `passed`, if any. The caller holds the per-call lock.
pub(super) async fn land_counts(
    ctx: &Arc<RouterCtx>,
    call: Call,
    passed: Option<WindowCap>,
    now_ms: i64,
    turn: &mut TurnScope,
) {
    let call_ref = call.call_ref.clone();
    ctx.state.update_quiet(call);
    end_past(ctx, &call_ref, passed, now_ms, turn).await;
}

/// Tear the resident call `call_ref`, unless it is ending already, down past
/// the limit its landed turn `passed`, if any. The caller holds the per-call
/// lock.
pub(super) async fn end_past(
    ctx: &Arc<RouterCtx>,
    call_ref: &str,
    passed: Option<WindowCap>,
    now_ms: i64,
    turn: &mut TurnScope,
) {
    if let Some(cap) = passed {
        Box::pin(tear_down(ctx, call_ref, cap, now_ms, turn)).await;
    }
}

/// [`end_past`] of a call past `cap`.
async fn tear_down(
    ctx: &Arc<RouterCtx>,
    call_ref: &str,
    cap: WindowCap,
    now_ms: i64,
    turn: &mut TurnScope,
) {
    let resident = ctx.state.peek(call_ref);
    let Some(call) = resident.filter(|c| c.state == CallModelState::Active) else { return };
    let config = ctx.ending_config_of(&call);
    let framework = ctx.framework_under(&config);
    match runaway_turn(&framework, call, cap, &ctx.owners(call_ref), now_ms, turn) {
        Ok(result) => {
            let label = &"the teardown of a call past a limit of its window";
            commit_turn(ctx, call_ref, result, now_ms, label, None, Some(turn)).await;
        }
        Err(tripped) => {
            super::notes::drain_discarded(ctx, turn);
            let safepoint = ctx.state.peek(call_ref);
            super::tripped::fail_turn(ctx, call_ref, None, tripped, safepoint, now_ms).await;
        }
    }
}
