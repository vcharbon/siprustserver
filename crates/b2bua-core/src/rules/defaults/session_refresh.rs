//! The refresh of a session this stack runs a timer on, where it is this
//! stack's to refresh (RFC 4028 §10, ADR-0094). `session-refresh` sends every
//! one; its answer, or its silence, arms the next:
//!
//! | what it draws | the next refresh |
//! | --- | --- |
//! | 2xx | half the interval later, by the 2xx itself |
//! | nobody reached, or no final | a step later, until the expiry |
//! | 405, 501 to the UPDATE | at once, a re-INVITE |
//! | 422 stating a `Min-SE` | at once |
//! | another refusal | a step later, or its `Retry-After` if longer |
//! | a fourth refusal since the last 2xx | none: the expiry decides |
//! | 408, 481 (`handle-481`) | none: the call ends |
//!
//! None is armed over the one a 2xx armed while the refresh was out, nor where
//! the party has taken the refresher's role since.

use b2bua_sdk::model::{Match, RuleAction, RuleContext, RuleDefinition, TimerDelay};
use b2bua_sdk::timer_delay::MAX_DELAY_MS;
use call::{
    CallModelState, CdrEventType, LegSessionTimer, RefreshedBy, RequestRecord, TerminationCause,
    TimerKey, TimerType,
};
use sip_message::header::retry_after_seconds;
use sip_message::{generators, HeaderName, SipResponse};

use super::core_rules::{ok, rule};
use crate::rules::pending_reinvite::a_realign_freed_by_own_invite;
use crate::session_timers::{update_unserved, REFRESH_STEP_MS, REFUSALS_RETRIED};

/// The rules of the module, in the order they are read.
pub(super) fn session_refresh_rules() -> Vec<RuleDefinition> {
    vec![refresh_rule(), refreshed_rule(), refused_rule(), unanswered_rule()]
}

fn refresh_rule() -> RuleDefinition {
    rule(
        call::SESSION_REFRESH_AUTHOR,
        &[],
        Match::timer().timer_type(TimerType::SessionRefresh).call_state(CallModelState::Active),
        |ctx| ok(vec![RuleAction::RefreshSession { leg_id: ctx.source_leg_id.to_string() }]),
    )
}

/// `session-refreshed`: the 2xx is this stack's alone, the session it refreshes
/// settled before any rule. What a re-INVITE's describes is not applied
/// (ADR-0094, L3).
fn refreshed_rule() -> RuleDefinition {
    rule(
        "session-refreshed",
        &["relay-non-invite-200"],
        Match::response().status_class(2).filter(|ctx| refresh_answered(ctx).is_some()),
        |ctx| {
            if !refresh_answered(ctx)?.is_invite() {
                return ok(vec![]);
            }
            let leg_id = ctx.source_leg_id.to_string();
            let mut actions = vec![RuleAction::AckLeg { leg_id, body: None }];
            actions.extend(a_realign_freed_by_own_invite(ctx));
            ok(actions)
        },
    )
}

fn refused_rule() -> RuleDefinition {
    rule(
        "session-refresh-refused",
        &[],
        Match::response().call_state(CallModelState::Active).filter(|ctx| {
            ctx.response().is_some_and(|r| r.status() >= 300 && r.status() != 481)
                && refresh_answered(ctx).is_some()
        }),
        |ctx| {
            let (resp, record) = (ctx.response()?, refresh_answered(ctx)?);
            if resp.status() == 408 {
                return ok(ended(ctx, resp));
            }
            let timer = due_again(ctx);
            let mut actions: Vec<RuleAction> = timer
                .and_then(|timer| refused_delay_ms(timer, record, resp))
                .map(|delay_ms| arm_refresh(ctx, delay_ms))
                .into_iter()
                .collect();
            if record.is_invite() {
                actions.extend(a_realign_freed_by_own_invite(ctx));
            }
            ok(actions)
        },
    )
}

/// `session-refresh-unanswered`: a refresh that reached nobody or drew no final
/// ends no call (ADR-0094, D1).
fn unanswered_rule() -> RuleDefinition {
    rule(
        "session-refresh-unanswered",
        &["handle-timeout"],
        Match::timeout()
            .call_state(CallModelState::Active)
            .filter(|ctx| refresh_timed_out(ctx) && stands(ctx)),
        |ctx| {
            let mut actions: Vec<RuleAction> =
                due_again(ctx).map(|_| arm_refresh(ctx, REFRESH_STEP_MS)).into_iter().collect();
            if ctx.timed_out_record().is_some_and(RequestRecord::is_invite) {
                actions.extend(a_realign_freed_by_own_invite(ctx));
            }
            ok(actions)
        },
    )
}

/// The refresh of this stack's that the current response answers.
fn refresh_answered<'a>(ctx: &RuleContext<'a>) -> Option<&'a RequestRecord> {
    ctx.answered_record().filter(|r| r.is_session_refresh())
}

/// Whether the current timeout is a refresh's: the one it settled, or a
/// re-INVITE's that drew a provisional, still in progress on its dialog.
fn refresh_timed_out(ctx: &RuleContext) -> bool {
    if let Some(record) = ctx.timed_out_record() {
        return record.is_session_refresh();
    }
    let last = ctx
        .source_leg()
        .and_then(call::helpers::carrying_dialog)
        .and_then(|dialog| dialog.sent_invite.as_ref());
    ctx.timeout_method().is_some_and(|m| m == "INVITE")
        && last.is_some_and(RequestRecord::is_session_refresh)
}

fn stands(ctx: &RuleContext) -> bool {
    ctx.source_leg().is_some_and(|leg| !call::helpers::leg_is_going_away(ctx.call.state(), leg))
}

/// The timer of the current leg where its refresh is still this stack's and
/// none is armed: a 2xx to another request since has armed one.
fn due_again<'a>(ctx: &RuleContext<'a>) -> Option<&'a LegSessionTimer> {
    let timer = ctx.source_leg().filter(|_| stands(ctx))?.session_timer.as_deref()?;
    let ours = timer.running.is_some_and(|running| running.refresher == RefreshedBy::Us);
    (ours && !ctx.call.timer_armed(&refresh_key(ctx))).then_some(timer)
}

fn refresh_key(ctx: &RuleContext) -> TimerKey {
    TimerKey::leg(TimerType::SessionRefresh, ctx.source_leg_id)
}

fn arm_refresh(ctx: &RuleContext, delay_ms: i64) -> RuleAction {
    RuleAction::arm(refresh_key(ctx), TimerDelay::millis(delay_ms))
}

/// How long after `resp` refused the refresh `record` the next is due, `None`
/// for never (module doc); `timer` has the refusal counted.
fn refused_delay_ms(
    timer: &LegSessionTimer,
    record: &RequestRecord,
    resp: &SipResponse,
) -> Option<i64> {
    if update_unserved(&record.method, resp.status()) {
        return Some(0);
    }
    if timer.refused > REFUSALS_RETRIED {
        return None;
    }
    if resp.status() == 422 && generators::min_se(resp.headers()).is_some() {
        return Some(0);
    }
    let asked = retry_after_seconds(resp.raw_text(HeaderName::RetryAfter)).unwrap_or(0);
    Some(i64::from(asked).saturating_mul(1000).clamp(REFRESH_STEP_MS, MAX_DELAY_MS))
}

/// The call ends by the leg whose party answered that it timed out (RFC 4028
/// §10).
fn ended(ctx: &RuleContext, resp: &SipResponse) -> Vec<RuleAction> {
    let leg_id = ctx.source_leg_id.to_string();
    vec![
        RuleAction::AddCdrEvent {
            event_type: CdrEventType::Bye,
            leg_id: leg_id.clone(),
            status_code: Some(i64::from(resp.status())),
            reason: Some(resp.reason().to_string()),
        },
        RuleAction::BeginTermination {
            reason: Some(resp.status().to_string()),
            cause: TerminationCause::RemoteFinal,
            by_leg: Some(leg_id),
        },
    ]
}
