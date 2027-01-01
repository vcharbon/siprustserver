//! The undecided predicate: a call is undecided from its birth until its first
//! routing decision applies, the caller is answered, or the call ends.

use call::{Call, CallModelState, DecisionKind, LegState};

use super::is_undecided;
use crate::config::B2buaConfig;
use crate::initial_invite::build_initial_call;
use crate::router::test_support::{invite, src};

/// A call as the INVITE's turn creates it, before the decision answers.
fn born() -> Call {
    let config = B2buaConfig { self_ordinal: "w0".into(), ..Default::default() };
    build_initial_call(
        &invite("w0", "w1", "undecided"),
        src(),
        &config,
        &mut sip_ids::TurnIds::fixed(1),
        0,
    )
}

#[test]
fn a_call_as_born_is_undecided() {
    assert!(is_undecided(&born()));
}

#[test]
fn a_call_with_an_applied_decision_is_decided() {
    let mut call = born();
    call::helpers::mark_decision(&mut call, 5, DecisionKind::Route, Some("a".into()), None);
    assert!(!is_undecided(&call), "a decision is on the record");
}

#[test]
fn a_decision_recorded_on_a_cancelled_setup_leaves_the_call_undecided() {
    let mut call = born();
    call::helpers::mark_decision(&mut call, 5, DecisionKind::Route, Some("a".into()), None);
    call.setup_cancelled = true;
    assert!(is_undecided(&call), "the recorded decision was never applied");
}

#[test]
fn a_call_whose_caller_was_answered_is_decided() {
    let mut call = born();
    *call.a_leg.invite_final_sent_mut() = Some(503);
    assert!(!is_undecided(&call), "the caller already has her final");
}

#[test]
fn a_call_that_dialled_a_leg_is_decided() {
    let mut call = born();
    let mut b = call.a_leg.clone();
    b.leg_id = "b-1".into();
    call::helpers::add_b_leg(&mut call, b);
    assert!(!is_undecided(&call), "a leg was dialled");
}

#[test]
fn an_ended_call_is_not_undecided() {
    let mut call = born();
    call.state = CallModelState::Terminated;
    call::testkit::stage_leg(&mut call.a_leg, LegState::Terminated);
    assert!(!is_undecided(&call), "nothing is left to settle");
}

#[test]
fn a_call_with_an_attempt_open_is_decided() {
    let mut call = born();
    call::helpers::open_attempt(&mut call, call::AttemptCause::Route, call::Deadline::Off);
    assert!(!is_undecided(&call), "an attempt is dialling");
}

/// A re-ask whose budget ran out before its turn ran, its permit wait being
/// the only thing that spends it, asks nothing and refuses the caller as an
/// unavailable decision: the record of a call no decision reached.
#[tokio::test(start_paused = true)]
async fn a_reask_past_its_budget_refuses_the_caller_unasked() {
    use crate::router::test_support::node;
    use crate::setup_budget::SetupBudget;

    let node = node("w0").await;
    let ctx = node.core.router_ctx().clone();
    let call = born();
    let call_ref = call.call_ref.clone();
    ctx.state.create(call, None);

    let started = tokio::time::Instant::now();
    let length = std::time::Duration::from_millis(100);
    tokio::time::advance(length).await;
    super::reask_turn(&ctx, &call_ref, SetupBudget::from_receipt(started, length)).await;

    assert!(!ctx.state.contains(&call_ref), "the refused call ended");
    let records = node.cdr.snapshot();
    let cdr = records.iter().find(|r| r.call_ref == call_ref).expect("its CDR");
    assert!(cdr.decision_log.is_empty(), "no decision: {cdr:?}");
    assert!(cdr.b_legs.is_empty(), "nothing dialled: {cdr:?}");
    assert!(cdr.events.iter().any(|e| e.status_code == Some(503)), "its 503: {cdr:?}");
}

/// A re-ask of a call whose INVITE requires an option tag this stack does not
/// understand refuses it on sight, as its first owner does: 420 (RFC 3261
/// §8.2.2.3), nothing asked, nothing dialled, cause `Admission`. A primary
/// that dies between the call's creation write and its refusal's leaves the
/// call so; the failover harness marks no turn point between the two writes.
#[tokio::test(start_paused = true)]
async fn a_reask_of_an_invite_requiring_an_unknown_tag_refuses_it_420_unasked() {
    use crate::router::test_support::node;
    use crate::setup_budget::SetupBudget;
    use sip_message::header::HeaderName;

    let node = node("w0").await;
    let ctx = node.core.router_ctx().clone();
    let req = invite("w0", "w1", "undecided-420")
        .thaw()
        .push_raw(HeaderName::Require, "x-nonexistent")
        .freeze()
        .expect("a request with one more header is complete");
    let config = B2buaConfig { self_ordinal: "w0".into(), ..Default::default() };
    let call = build_initial_call(&req, src(), &config, &mut sip_ids::TurnIds::fixed(1), 0);
    let call_ref = call.call_ref.clone();
    ctx.state.create(call, None);

    let length = std::time::Duration::from_millis(5_000);
    super::reask_turn(
        &ctx,
        &call_ref,
        SetupBudget::from_receipt(tokio::time::Instant::now(), length),
    )
    .await;

    assert!(!ctx.state.contains(&call_ref), "the refused call ended");
    let records = node.cdr.snapshot();
    let cdr = records.iter().find(|r| r.call_ref == call_ref).expect("its CDR");
    assert!(cdr.decision_log.is_empty(), "nothing asked: {cdr:?}");
    assert!(cdr.b_legs.is_empty(), "nothing dialled: {cdr:?}");
    assert!(cdr.events.iter().any(|e| e.status_code == Some(420)), "its 420: {cdr:?}");
    let cause = cdr.termination.as_ref().map(|t| t.cause);
    assert_eq!(cause, Some(call::TerminationCause::Admission));
}

/// A re-ask whose route would dial past the legs' cap trips as the initial
/// INVITE's turn does (ADR-0057 §4): nothing is dialled, the record stays as
/// the re-ask found it and owes its limiter release, and the trip is counted
/// and reported for the verdict that ends the call.
#[tokio::test(start_paused = true)]
async fn a_reask_past_a_cap_trips_and_dials_nothing() {
    use crate::config::{AgeCap, Cap};
    use crate::router::test_support::node_with;
    use crate::setup_budget::SetupBudget;

    let node = node_with("w0", |c| c.caps.legs = AgeCap { base: 0, per_hour: 0 }).await;
    let ctx = node.core.router_ctx().clone();
    let call = born();
    let call_ref = call.call_ref.clone();
    ctx.state.create(call, None);

    let length = std::time::Duration::from_millis(5_000);
    let budget = SetupBudget::from_receipt(tokio::time::Instant::now(), length);
    super::reask_turn(&ctx, &call_ref, budget).await;
    assert_eq!(ctx.metrics.cap_trips_of(Cap::Legs), 1, "the re-ask's route tripped");
    let resident = ctx.state.peek(&call_ref).expect("the safepoint stays resident");
    assert!(resident.b_legs.is_empty(), "nothing is dialled");
    assert!(resident.decision_log.is_empty(), "the re-ask's decision is discarded");
    assert!(resident.limiter.owed_release().is_some(), "its admit's release is owed");
    assert_eq!(ctx.metrics.reaper_verdicts_total(), 1, "the trip is reported");
}

/// The ending's notice of a call whose INVITE's branch another transaction
/// here holds, as the router loop takes it: the call ends with one CDR,
/// nothing asked and nothing on the wire. A notice of another incarnation, or
/// of a call decided meanwhile, ends nothing; one of a call already gone
/// leaves no queue.
#[tokio::test(start_paused = true)]
async fn an_ending_notice_ends_its_own_undecided_call_alone_off_the_wire() {
    use std::time::Duration;

    use sip_net::{BindUdpOpts, SignalingNetwork};
    use sip_net_testkit::SimulatedSignalingNetwork;

    use crate::router::test_support::{heard, node_on};

    let net = SimulatedSignalingNetwork::new(1);
    let node = node_on(&net, "w0", |_| {}, Vec::new()).await;
    let caller = net.bind_udp(BindUdpOpts::new(src(), 64)).await.unwrap();
    let ctx = node.core.router_ctx().clone();
    let call = born();
    let call_ref = call.call_ref.clone();
    let notice = super::notice(&call, super::ENDS, serde_json::json!(0));
    let taken = |notice: b2bua_sdk::event::CallEvent| async {
        ctx.reentry_tx.send(notice).unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
    };

    let mut decided = call.clone();
    call::helpers::mark_decision(&mut decided, 5, DecisionKind::Route, Some("a".into()), None);
    ctx.state.create(decided, None);
    taken(notice.clone()).await;
    assert!(ctx.state.contains(&call_ref), "a call decided meanwhile lives on");

    ctx.state.update(&ctx.state.held(&call.call_ref), call);
    let mut another = notice.clone();
    if let b2bua_sdk::event::CallEvent::InternalEvent { incarnation, .. } = &mut another {
        *incarnation = Some("another".into());
    }
    taken(another).await;
    assert!(ctx.state.contains(&call_ref), "another incarnation's ending is not this call's");

    for _ in 0..2 {
        taken(notice.clone()).await;
        assert!(!ctx.state.contains(&call_ref), "the call ended");
        assert!(!ctx.dispatcher.has_queue(&call_ref), "no queue is left behind");
    }
    let lines = heard(caller.as_ref(), Duration::from_millis(500)).await;
    assert!(lines.is_empty(), "nothing is sent on the other transaction: {lines:?}");
    let cdrs = node.cdr.snapshot();
    assert_eq!(cdrs.len(), 1, "its one CDR");
    assert!(cdrs[0].decision_log.is_empty(), "nothing asked: {:?}", cdrs[0]);
    assert_eq!(ctx.state.lock_count(), 0, "no lock entry is left behind");
}
