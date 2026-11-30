//! The fork service: on the callee's INVITE 2xx it answers the caller under a
//! fresh To-tag A2 (`AnswerALegNewDialog`) delivering that final, bridges the
//! two legs, and retires.

use b2bua::rules::{
    Effect, Match, RelayedFinal, RuleAction, RuleCall, RuleContext, RuleDefinition,
    RuleHandleResult, ServiceSeed, Terminal,
};
use b2bua::{define_service, sm_rule};
use call::{CdrEventType, Direction, LegState, TimerKey, TimerType};
use sip_message::generators::SourceBody;

define_service! {
    id: "fork",
    machine: FORK,
    states: ForkState { Waiting },
    init: |_call: &RuleCall| Some(ServiceSeed::new(ForkState::Waiting.label())),
    rules: [ answer_under_a2() ],
}

/// Supersedes the core `confirm-dialog`: the same confirm + bridge, the
/// answer minted under A2 with the callee's final as the delivered one.
fn answer_under_a2() -> RuleDefinition {
    sm_rule! {
        id: "fork-answer-under-a2",
        machine: FORK,
        active: [ ForkState::Waiting ],
        transitions: [ ForkState::Waiting => Terminal ],
        effects: [
            Effect::Respond { status: 200, label: "200 under a fresh To-tag A2, delivering the callee final" },
            Effect::GuardTimer { timer: TimerType::NoAnswer, scope: call::TimerScopeKind::Leg, label: "disarm the ring timer" },
            Effect::GuardTimer { timer: TimerType::SetupTimeout, scope: call::TimerScopeKind::Setup, label: "disarm the setup timer" },
            Effect::LifecycleCommand { label: "bridge caller and callee" },
        ],
        matcher: Match::response()
            .method("INVITE")
            .status_class(2)
            .direction(Direction::FromB)
            .leg_states(&[LegState::Trying, LegState::Early]),
        handle: |ctx: &RuleContext| {
            let callee_final = ctx.response()?;
            let b = ctx.source_leg_id.to_string();
            let a = ctx.call.a_leg().leg_id.clone();
            Some(RuleHandleResult::new(vec![
                RuleAction::ConfirmDialog { leg_id: b.clone() },
                RuleAction::AnswerALegNewDialog {
                    status: 200,
                    reason: "OK".into(),
                    body: Some(b2bua_sdk::model::Body::from_leg(
                        callee_final.body().to_vec(),
                        b.clone(),
                    )),
                    to_tag: None,
                    header_updates: vec![],
                    relayed: RelayedFinal::of(
                        callee_final,
                        ctx.call.a_leg_invite(),
                        200,
                        SourceBody::Verbatim,
                        ctx.config,
                    ),
                },
                RuleAction::AddCdrEvent {
                    event_type: CdrEventType::Answer,
                    leg_id: b.clone(),
                    status_code: Some(200),
                    reason: None,
                },
                RuleAction::cancel(TimerKey::leg(TimerType::NoAnswer, &b)),
                RuleAction::cancel(TimerKey::setup(TimerType::SetupTimeout)),
                RuleAction::Merge { leg_a: a, leg_b: b },
                RuleAction::ClearState { machine: FORK },
            ]))
        },
    }
}
