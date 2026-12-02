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

/// The caller's ACK of a re-INVITE round the record holds open, its final
/// sent by another owner (ADR-0055 §4): the ACK goes on to the callee, who
/// answered the relayed round, carrying her leg (RFC 3261 §13.2.2.4).
#[test]
fn the_evidence_ack_relayed_to_the_callee_carries_the_callers_leg() {
    let mut call = call_answered_and_acked();
    let b = call.b_legs.iter_mut().find(|l| l.leg_id == "b-1").expect("bob's leg");
    call::testkit::stage_reinvite_round(b, "z9hG4bK-round", call::testkit::RoundStage::Open);
    call::helpers::merge_leg(&mut call, "a", "b-1");
    let round = u32::try_from(call::testkit::STAGED_ROUND_CSEQ).expect("a CSeq");
    let invite = in_dialog_request(Method::Ack);
    let cseq = sip_message::header::CSeq::new(round, Method::Ack);
    let ack = invite.thaw().set(cseq).freeze().expect("the caller's ACK of the round");
    let event = CallEvent::sip(SipMessage::Request(ack), "127.0.0.1:5060".parse().unwrap());
    let config = B2buaConfig::default();
    let mut id_gen = scope(1);
    let action = RuleAction::EndOnEvidence { leg_id: "a".into() };
    let result = exec_on(&call, &event, "a", &config, &mut id_gen, &[action]);
    let ack = request_of(&result.effects.outbound, &Method::Ack);
    assert_eq!(ack.leg_id.as_deref(), Some("b-1"));
    assert_eq!(ack.from_leg.as_deref(), Some("a"), "the ACK carries the caller's");
}
