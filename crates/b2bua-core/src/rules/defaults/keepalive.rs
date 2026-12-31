//! The liveness probe: every interval, each peered leg is sent an in-dialog
//! OPTIONS (RFC 3261 §11), but for one a session timer watches (ADR-0094). The
//! probe has one deadline, its own transaction's Timer F; what ends the call on
//! it is `super::keepalive_failure`'s.

use b2bua_sdk::model::{Match, RuleAction, RuleContext, RuleDefinition, TimerDelay};
use call::{CallModelState, TimerKey, TimerType};

use super::core_rules::{keepalive_interval, ok, rule};

/// `keepalive`: its timer is armed again whatever it probes, since the call's
/// message window closes on it.
pub(super) fn keepalive_rule() -> RuleDefinition {
    rule(
        call::KEEPALIVE_AUTHOR,
        &[],
        Match::timer().timer_type(TimerType::Keepalive).call_state(CallModelState::Active),
        |ctx| {
            let probed = ctx.call.all_peered_legs().into_iter().filter(|leg| !watched(ctx, leg));
            let mut actions: Vec<RuleAction> = probed
                .map(|leg_id| RuleAction::SendRequestToLeg {
                    leg_id,
                    method: "OPTIONS".into(),
                    body: None,
                    headers: vec![],
                })
                .collect();
            actions.push(RuleAction::arm(
                TimerKey::call(TimerType::Keepalive),
                TimerDelay::secs(keepalive_interval(ctx)),
            ));
            ok(actions)
        },
    )
}

/// Whether a session timer watches `leg_id`: one runs there, and refreshes the
/// session before a silent call is reaped. The probe of a leg with a longer
/// one is what keeps its call from the reaper.
fn watched(ctx: &RuleContext, leg_id: &str) -> bool {
    let mut legs = std::iter::once(ctx.call.a_leg()).chain(ctx.call.b_legs());
    let leg = legs.find(|leg| leg.leg_id == leg_id);
    leg.and_then(|leg| leg.session_timer.as_ref()?.running).is_some_and(|running| {
        i64::from(running.interval_sec).saturating_mul(1000) <= ctx.config.reaper_idle_max_ms()
    })
}
