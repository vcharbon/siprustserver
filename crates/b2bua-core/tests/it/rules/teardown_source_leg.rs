//! The leg a teardown carries forward (`OutboundSipEffect::from_leg`,
//! ADR-0075): the leg whose BYE or failure the minted message carries to
//! another leg, a BYE held behind an ACK included.

use super::fixtures::*;
use super::*;
use b2bua_core::effects::{OutboundBody, OutboundSipEffect};

/// The one outbound effect of `effects` that is a `method` request.
fn request_of<'a>(effects: &'a [OutboundSipEffect], method: &Method) -> &'a OutboundSipEffect {
    let mut found = effects
        .iter()
        .filter(|e| matches!(&e.body, OutboundBody::Request(r) if r.method() == method));
    let effect = found.next().unwrap_or_else(|| panic!("a {method} among {effects:?}"));
    assert!(found.next().is_none(), "one {method}");
    effect
}

fn bye_from_b1() -> CallEvent {
    let bye = in_dialog_request(Method::Bye);
    CallEvent::sip(SipMessage::Request(bye), "10.0.0.2:5070".parse().unwrap())
}

/// What `relay-bye` answers bob's BYE with: his leg ended, the call's
/// termination begun by him.
fn ending_on_bobs_bye() -> [RuleAction; 3] {
    [
        RuleAction::Respond { status: 200, reason: "OK".into(), body: vec![], content_type: None },
        RuleAction::TerminateLeg { leg_id: "b-1".into(), end: LegEnd::PeerByeAnswered },
        RuleAction::BeginTermination {
            reason: Some("BYE".into()),
            cause: TerminationCause::RemoteBye,
            by_leg: Some("b-1".into()),
        },
    ]
}

/// bob's BYE while the caller's 2xx awaits her ACK: the BYE toward her waits
/// behind that ACK (RFC 3261 §15) and leaves on it carrying bob's leg.
#[test]
fn a_bye_queued_behind_the_callers_ack_carries_the_leg_whose_bye_it_carries() {
    let call = call_with_retained_answered_2xx();
    let result = execute_from_b1(&call, &bye_from_b1(), &ending_on_bobs_bye());
    let held = result
        .call
        .a_leg
        .dialogs
        .iter()
        .find_map(|d| d.queued_behind(call::Behind::AnswerAck).next());
    assert!(matches!(held, Some(call::QueuedRequest::Bye { .. })), "the BYE waits: {held:?}");
    let (_, _, fx) = discharge_ack(&result.call, "a");
    let bye = request_of(&fx.outbound, &Method::Bye);
    assert_eq!(bye.leg_id.as_deref(), Some("a"));
    assert_eq!(bye.from_leg.as_deref(), Some("b-1"), "the held BYE carries bob's hang-up");
}

/// The caller's final restating the failure of the leg a `/call/failure`
/// consult named carries that leg.
#[test]
fn a_restated_failure_carries_the_failed_leg() {
    let mut call = test_call();
    let mut b = b_leg_pending();
    call::testkit::stage_leg(&mut b, LegState::Terminated);
    call::helpers::add_b_leg(&mut call, b);
    let payload =
        serde_json::json!({ "status": 486, "reason": "Busy Here", "failed_leg_id": "b-1" });
    let event = fold_event(&call, "call-failure-result", "terminate", payload);
    let config = B2buaConfig::default();
    let mut id_gen = scope(1);
    let action = RuleAction::RelayFailureToALeg { status: 486, reason: "Busy Here".into() };
    let result = exec_on(&call, &event, "a", &config, &mut id_gen, &[action]);
    let finals: Vec<&OutboundSipEffect> = result
        .effects
        .outbound
        .iter()
        .filter(|e| matches!(&e.body, OutboundBody::Response(r) if r.status() == 486))
        .collect();
    assert_eq!(finals.len(), 1, "one 486 to the caller");
    assert_eq!(finals[0].from_leg.as_deref(), Some("b-1"));
}
