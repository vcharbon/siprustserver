//! The turns of a call's limiter refresh, which no rule sees: its fire and its
//! answer ([`crate::limiter::refresh_turn`]). Each is an event of the call's
//! window, held to its limit as the rules' turns are
//! ([`b2bua_core::rule_chain::message_cap`]); the caller lands the turn and
//! ends a call past the limit behind it ([`super::runaway`]).

use std::sync::Arc;

use b2bua_core::rule_chain::message_cap::{count, WindowCap};
use b2bua_sdk::event::CallEvent;
use call::Call;

use super::RouterCtx;
use crate::effects::HandlerResult;
use crate::limiter::refresh_batch::RefreshAnswered;
use crate::limiter::refresh_turn::{apply_answer, on_refresh_due};
use crate::rule_chain::enforced;
use crate::turn_scope::TurnScope;

/// A turn's result, and the limit it took the call past.
type Counted = (HandlerResult, Option<WindowCap>);

/// The turn of the refresh `event` finds due.
pub(super) fn due(
    ctx: &Arc<RouterCtx>,
    mut call: Call,
    event: &CallEvent,
    now_ms: i64,
    turn: &mut TurnScope,
) -> Counted {
    let passed = count(&ctx.config, &mut call, event, &mut turn.notes);
    let (before, call_ref) = (call.clone(), call.call_ref.clone());
    let due = on_refresh_due(&ctx.limiter, call, &call_ref, now_ms);
    (enforced(&ctx.framework(), &before, due, now_ms, &mut turn.notes), passed)
}

/// The turn of `answer`, which `event` carries; `None` where it leaves the
/// call as it was but for its window's counts, landed here.
pub(super) async fn answered(
    ctx: &Arc<RouterCtx>,
    mut call: Call,
    event: &CallEvent,
    answer: &RefreshAnswered,
    now_ms: i64,
    turn: &mut TurnScope,
) -> Option<Counted> {
    let passed = count(&ctx.config, &mut call, event, &mut turn.notes);
    let before = call.clone();
    if let Some(applied) = apply_answer(&ctx.metrics, call, answer, now_ms) {
        return Some((
            enforced(&ctx.framework(), &before, applied, now_ms, &mut turn.notes),
            passed,
        ));
    }
    let call_ref = before.call_ref.clone();
    ctx.state.update_quiet(before);
    super::runaway::end_past(ctx, &call_ref, passed, now_ms, turn).await;
    None
}
