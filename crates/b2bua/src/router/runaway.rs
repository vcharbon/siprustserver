//! The teardown of a call that an event the shell served itself, outside the
//! rule chain, took past a limit of its window
//! ([`b2bua_core::rule_chain::message_cap`]): a turn of its own, behind what
//! that event landed.

use std::sync::Arc;

use b2bua_core::rule_chain::message_cap::{runaway_turn, WindowCap};
use call::CallModelState;

use super::commit::commit_turn;
use super::RouterCtx;
use crate::turn_scope::TurnScope;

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
    let Some(cap) = passed else { return };
    let resident = ctx.state.peek(call_ref);
    let Some(call) = resident.filter(|c| c.state == CallModelState::Active) else { return };
    let config = ctx.ending_config_of(&call);
    let framework = ctx.framework_under(&config);
    match runaway_turn(&framework, call, cap, &ctx.owners(call_ref), now_ms, turn) {
        Ok(result) => {
            let label = &"the teardown of a call past a limit of its window";
            Box::pin(commit_turn(ctx, call_ref, result, now_ms, label, None, Some(turn))).await;
        }
        Err(tripped) => {
            super::notes::drain_discarded(ctx, turn);
            let safepoint = ctx.state.peek(call_ref);
            let fail = super::tripped::fail_turn(ctx, call_ref, None, tripped, safepoint, now_ms);
            Box::pin(fail).await;
        }
    }
}
