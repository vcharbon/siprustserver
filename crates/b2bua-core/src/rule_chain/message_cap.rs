//! The message cap's teardown of a runaway call: a turn that pushes the call's
//! per-interval message count past `max_messages_per_call` ends the call
//! through the standard executor, after the turn's own event was serviced. A
//! request the shell refused before the rules counts as any event does
//! ([`count_refused`]), and the call it takes past the cap ends on a turn of
//! its own ([`runaway_turn`]), behind that request's answer.

use b2bua_sdk::failure_image::no_failure_image;
use b2bua_sdk::model::RuleAction;
use call::{Call, CallModelState, LegState, TerminationCause};

use super::{settle_turn, Framework, TurnInput};
use crate::caps::{Checked, Gauge, Tripped};
use crate::config::B2buaConfig;
use crate::effects::HandlerResult;
use crate::rules::lifecycle_delivery::TurnStart;
use crate::rules::{ActionExecutor, RuleCall, RuleContext};
use crate::turn_scope::TurnScope;

/// Whether `call`, still live, counts more messages in its liveness interval
/// than `config` allows a call.
pub(super) fn past_cap(config: &B2buaConfig, call: &Call) -> bool {
    let counted = call.message_count.unwrap_or(0);
    i64::try_from(config.max_messages_per_call).is_ok_and(|cap| counted > cap)
        && !matches!(call.state, CallModelState::Terminating | CallModelState::Terminated)
}

/// Count on `call` a request the shell refused before the rules, one message
/// as every in-dialog event is; whether it takes the call past its cap.
pub fn count_refused(config: &B2buaConfig, call: &mut Call) -> bool {
    call.message_count = Some(call.message_count.unwrap_or(0).saturating_add(1));
    past_cap(config, call)
}

/// The turn that tears `call` down past its message cap, `input` naming the
/// refused request that took it there, held to the per-call caps as
/// [`super::rule_chain_turn`] is.
pub fn runaway_turn(
    fw: &Framework<'_>,
    call: Call,
    input: TurnInput<'_>,
    turn: &mut TurnScope,
) -> Result<HandlerResult, Tripped> {
    let checked = Checked::of(&call, input.event);
    let (gauge, start) = (Gauge::of(&call), TurnStart::of(&call));
    let now_ms = input.now_ms;
    let mut exec = ActionExecutor { config: fw.config, owners: &input.owners, turn, now_ms };
    let ctx = RuleContext {
        call: RuleCall::new(&call),
        call_ref: input.call_ref,
        event: input.event,
        source_leg_id: input.source_leg_id,
        direction: input.direction,
        now_ms,
        config: fw.config,
        discharged: None,
        resolved: &input.resolved,
    };
    let result = tear_down_runaway(fw, &mut exec, HandlerResult::new(call.clone()), &ctx);
    let result = settle_turn(fw, &start, result, &mut exec, now_ms);
    crate::caps::hold(&fw.config.caps, &gauge, checked, turn, result)
}

/// Tear the runaway call `result` leaves down, `turn` being the context the
/// rules read. Per-leg BYE/CANCEL, dialog-tag ownership and the safety-timer
/// contract apply exactly as a rule-driven termination would, and the turn
/// closes with the terminal invariants as a rule-driven termination does: a
/// call whose legs are all resolved here is `Terminated` — CDR written,
/// limiter released, removed — in this turn. The RFC 3326 cause rides the
/// reason (it must start with "SIP"). The caller's 503 is the stack's own
/// refusal: it carries nothing of a failed peer, also in the turn that folds
/// a `/call/failure` consult (ADR-0017 X2).
pub(super) fn tear_down_runaway(
    fw: &Framework<'_>,
    exec: &mut ActionExecutor,
    mut result: HandlerResult,
    turn: &RuleContext<'_>,
) -> HandlerResult {
    let cap_ctx = RuleContext {
        call: RuleCall::new(&result.call),
        call_ref: turn.call_ref,
        event: turn.event,
        source_leg_id: turn.source_leg_id,
        direction: turn.direction,
        now_ms: turn.now_ms,
        config: turn.config,
        discharged: turn.discharged,
        resolved: turn.resolved,
    };
    // An UNANSWERED a-leg (still trying/early) has no final response yet:
    // `begin_termination` assumes the firing *rule* already replied (as
    // `setup-timeout` does via RespondToALeg) and so only settles the leg's
    // disposition. The cap fires from the router, not a rule, so nobody
    // replied — without this the caller's INVITE hangs until its own
    // Timer B and the limiter slot is held until the ~32 s
    // TerminatingTimeout. Send the 503 cap cause as the caller's final so
    // the INVITE resolves now and the call terminates (decrementing the
    // limiter) immediately. An answered a-leg (confirmed) takes the BYE
    // path inside begin_termination — no response then.
    let mut cap_actions = Vec::new();
    if matches!(result.call.a_leg.state(), LegState::Trying | LegState::Early) {
        cap_actions.push(RuleAction::MergeCallExt { ext: no_failure_image() });
        cap_actions.push(RuleAction::RespondToALeg {
            status: 503,
            reason: "Service Unavailable".into(),
            header_updates: vec![],
            contacts: vec![],
        });
    }
    cap_actions.push(RuleAction::BeginTermination {
        reason: Some("SIP;cause=503;text=\"message-cap-exceeded\"".into()),
        cause: TerminationCause::MessageCap,
        by_leg: None,
    });
    let before = result.call.clone();
    let cap = exec.execute(&cap_actions, &result.call, &cap_ctx);
    result.call = cap.call;
    result.effects.critical.extend(cap.effects.critical);
    result.effects.outbound.extend(cap.effects.outbound);
    result.effects.soft.extend(cap.effects.soft);
    result.effects.buffered.extend(cap.effects.buffered);
    result.effects.fire_and_forget.extend(cap.effects.fire_and_forget);
    exec.turn.notes.message_cap_terminated();
    result = crate::rules::invariants::enforce(
        fw.obligations,
        &before,
        crate::rules::invariants::finalize(result),
        turn.now_ms,
        crate::rules::invariants::UnansweredCaller::Answer(&fw.config.minted_final_advertisement),
        &mut exec.turn.notes,
    );
    result
}
