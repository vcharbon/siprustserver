//! `relayed-request-unreached`: a request relayed to a party no connection
//! opens to ends its own transaction alone where a session timer runs on that
//! party's leg (ADR-0094 §11): the timer's expiry ends the call, unless the
//! party is back before. A PRACK keeps [`super::request_timeouts`]' reading, which
//! ends nothing beyond it.

use b2bua_sdk::model::{Match, RuleAction, RuleContext, RuleDefinition};
use call::{CallModelState, TxnTimeoutKind};

use super::core_rules::{ok, rule};
use crate::rules::actions::relay_timed_out;

pub(super) fn relayed_request_unreached_rule() -> RuleDefinition {
    rule(
        "relayed-request-unreached",
        &["handle-timeout"],
        Match::timeout().call_state(CallModelState::Active).filter(|ctx| {
            ctx.timeout_kind() == Some(TxnTimeoutKind::Unreachable)
                && a_timer_watches_the_party(ctx)
                && relay_timed_out(ctx).is_some_and(|(_, relay)| relay.method != "PRACK")
        }),
        |_ctx| ok(vec![RuleAction::RefuseUnreached]),
    )
}

fn a_timer_watches_the_party(ctx: &RuleContext) -> bool {
    ctx.source_leg().is_some_and(|leg| {
        leg.session_timer.as_ref().is_some_and(|timer| timer.running.is_some())
            && !call::helpers::leg_is_going_away(ctx.call.state(), leg)
    })
}
