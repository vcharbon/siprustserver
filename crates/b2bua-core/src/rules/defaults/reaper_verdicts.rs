//! The CORE_LAYER rules that handle the call reaper's verdicts, and their
//! bodies (ADR-0020 X1): a call found dead is forced terminal, sending only
//! what it held to send; a call whose legs are alive — condemned for its
//! overflow, its message cap or its Call-ID's message budget, or whose handler
//! panicked — is torn down on the wire while Active, and forced terminal the
//! same way once going away.

use b2bua_sdk::config::Cap;
use b2bua_sdk::event::CallEvent;
use b2bua_sdk::model::{Match, RuleAction, RuleContext, RuleDefinition, RuleHandleResult};
use call::{CallModelState, CdrEventType, TerminationCause};

use super::core_rules::rule;

/// The `reaper-overflow` body. The call is condemned for flooding its
/// dispatch overflow, not found dead: its legs are alive, so they are torn
/// down on the wire ([`teardown_on_the_wire`]). It does not run on a call
/// already terminating.
pub(super) fn reap_overflow(ctx: &RuleContext) -> Option<RuleHandleResult> {
    teardown_on_the_wire(ctx, "dispatch-overflow", TerminationCause::Supervisor)
}

/// The `reaper-message-cap` body: the call crossed its lifetime message cap.
/// An Active call's live legs are torn down on the wire; a terminating call
/// is forced terminal now, the BYE of a peer still owed one leaving.
pub(super) fn reap_message_cap(ctx: &RuleContext) -> Option<RuleHandleResult> {
    const REASON: &str = "message-cap-lifetime";
    match ctx.call.state() {
        CallModelState::Active => teardown_on_the_wire(ctx, REASON, TerminationCause::MessageCap),
        _ => force_terminal(ctx, REASON, TerminationCause::MessageCap),
    }
}

/// The `reaper-message-budget` body: a Call-ID the call holds passed its
/// message budget and is muted (ADR-0063 §4). An Active call's live legs are
/// torn down on the wire, the muted leg's messages dropped by the transaction
/// layer; a terminating call is forced terminal now, its cause kept where one
/// is named.
pub(super) fn reap_message_budget(ctx: &RuleContext) -> Option<RuleHandleResult> {
    const REASON: &str = "message-budget";
    match ctx.call.state() {
        CallModelState::Active => {
            teardown_on_the_wire(ctx, REASON, TerminationCause::MessageBudget)
        }
        _ => force_terminal(ctx, REASON, TerminationCause::MessageBudget),
    }
}

/// The `reaper-fatal-error` body: a turn of the call panicked, hung, crossed
/// a per-call cap (ADR-0057 §4), met a description past its bound or
/// against its party's media keys (RFC 4568 §5.1.3) or a move the relay
/// renewed no key for, or had a
/// message stopped for a key it states (ADR-0095), its legs are alive. An Active call's
/// live legs are torn down on the wire ([`teardown_on_the_wire`]); a
/// terminating call's teardown is not sent again: it is forced terminal now.
/// The router sends the caller the rejection its record states, ahead of this
/// rule, when a panic drew the verdict. The CDR names the cap a trip crossed,
/// which never reaches the wire.
pub(super) fn reap_handler_panic(ctx: &RuleContext) -> Option<RuleHandleResult> {
    let reason = match tripped_cap(ctx) {
        Some(cap) => cap.cdr_reason(),
        None if names(ctx, "description") => "description-past-bound",
        None if names(ctx, "negotiation") => "media-keys-refused",
        None if names(ctx, "renewal") => "media-keys-not-renewed",
        None if names(ctx, "key") => "key-may-not-leave",
        None => "handler-panic",
    };
    match ctx.call.state() {
        CallModelState::Active => teardown_on_the_wire(ctx, reason, TerminationCause::Supervisor),
        _ => force_terminal(ctx, reason, TerminationCause::Supervisor),
    }
}

/// Whether the verdict's payload holds `key`.
fn names(ctx: &RuleContext, key: &str) -> bool {
    matches!(ctx.event, CallEvent::InternalEvent { payload, .. } if payload.get(key).is_some())
}

/// The cap a verdict's tripped turn crossed, from its payload.
fn tripped_cap(ctx: &RuleContext) -> Option<Cap> {
    let CallEvent::InternalEvent { payload, .. } = ctx.event else { return None };
    payload.get("cap").and_then(|c| c.as_str()).and_then(Cap::of_label)
}

/// The `reaper-stale` body, for a call found dead: it is forced terminal, its
/// established legs sent no BYE. Only what it held to send leaves.
pub(super) fn reap_stale(ctx: &RuleContext) -> Option<RuleHandleResult> {
    force_terminal(ctx, "reaper-stale", TerminationCause::Supervisor)
}

/// End a call whose legs are alive: the reason on the CDR, then the ordinary
/// teardown — BYE to each confirmed leg, CANCEL to each early b-leg, the
/// final an unanswered a-leg is owed — with `TerminatingTimeout` bounding
/// the wait for their answers.
pub(crate) fn teardown_on_the_wire(
    ctx: &RuleContext,
    reason: &'static str,
    cause: TerminationCause,
) -> Option<RuleHandleResult> {
    Some(RuleHandleResult::new(vec![
        RuleAction::AddCdrEvent {
            event_type: CdrEventType::Bye,
            leg_id: ctx.call.a_leg().leg_id.clone(),
            status_code: None,
            reason: Some(reason.into()),
        },
        RuleAction::BeginTermination { reason: Some(reason.into()), cause, by_leg: None },
    ]))
}

/// [`force_terminal_actions`] as a rule's result.
fn force_terminal(
    ctx: &RuleContext,
    reason: &'static str,
    cause: TerminationCause,
) -> Option<RuleHandleResult> {
    Some(RuleHandleResult::new(force_terminal_actions(ctx, reason, cause)))
}

/// End the call now, whatever it waits for: `reason` on its CDR, then what it
/// still holds to send and every leg terminal
/// ([`RuleAction::TerminateCall`]), so the call ends in this turn. `cause` is
/// kept only where the call names none yet: the first termination names who
/// ended the call.
pub(crate) fn force_terminal_actions(
    ctx: &RuleContext,
    reason: &'static str,
    cause: TerminationCause,
) -> Vec<RuleAction> {
    vec![
        RuleAction::AddCdrEvent {
            event_type: CdrEventType::Bye,
            leg_id: ctx.call.a_leg().leg_id.clone(),
            status_code: None,
            reason: Some(reason.into()),
        },
        RuleAction::TerminateCall { cause, by_leg: None },
    ]
}

/// The CORE_LAYER rules of the call reaper's verdicts, one per outcome but
/// `discharge` and `release`, the second and third strikes, which the router
/// runs with no rule (ADR-0020 X1/X6). Each records its reason on the CDR and
/// begins termination.
pub(super) fn reaper_verdict_rules() -> [RuleDefinition; 5] {
    [
        rule(
            "reaper-stale",
            &[],
            Match::internal_event()
                .topic(crate::reaper_verdict::REAPER_TOPIC)
                .outcome(crate::reaper_verdict::OUTCOME_STALE),
            reap_stale,
        )
        .runs_while_terminating(),
        rule(
            "reaper-fatal-error",
            &[],
            Match::internal_event()
                .topic(crate::reaper_verdict::REAPER_TOPIC)
                .outcome(crate::reaper_verdict::OUTCOME_FATAL),
            reap_handler_panic,
        )
        .runs_while_terminating(),
        rule(
            "reaper-overflow",
            &[],
            Match::internal_event()
                .topic(crate::reaper_verdict::REAPER_TOPIC)
                .outcome(crate::reaper_verdict::OUTCOME_OVERFLOW),
            reap_overflow,
        ),
        rule(
            "reaper-message-cap",
            &[],
            Match::internal_event()
                .topic(crate::reaper_verdict::REAPER_TOPIC)
                .outcome(crate::reaper_verdict::OUTCOME_MESSAGE_CAP),
            reap_message_cap,
        )
        .runs_while_terminating(),
        rule(
            "reaper-message-budget",
            &[],
            Match::internal_event()
                .topic(crate::reaper_verdict::REAPER_TOPIC)
                .outcome(crate::reaper_verdict::OUTCOME_MESSAGE_BUDGET),
            reap_message_budget,
        )
        .runs_while_terminating(),
    ]
}
