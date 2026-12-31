//! A parked undecided call whose caller's INVITE copy was left to its arming,
//! ended before that arming by the backup's own ending: the takeover copy
//! asked the decision, rejected the caller and wrote the ended call back
//! (ADR-0055 §3). Her next copy draws the final the ended call records
//! (RFC 3261 §17.2.1) and is no new call: no decision is asked for a call that
//! already ended.

use std::sync::atomic::Ordering;
use std::time::Duration;

use call::{CallModelState, TerminationCause};
use sip_message::generators::{generate_response, GenerateResponseOpts};

use super::deferred_copy_tests::{Scene, CID};
use crate::config::B2buaConfig;
use crate::router::reclaim::reconcile_reverse_flush;
use crate::router::reclaim::tests::body;
use crate::router::test_support::{invite, src};
use crate::store::{CallStore, CallTopology, Enveloped, PartitionRole, PutOpts};

/// `call` as the backup's takeover copy ended it, the 480 it sent the caller
/// recorded, its vector past the parked copy's.
pub(super) fn rejected_by_the_backup(mut call: call::Call) -> Enveloped {
    let opts = GenerateResponseOpts::default();
    let refused =
        generate_response(&invite("w0", "w1", CID), 480, "Temporarily Unavailable", &opts).unwrap();
    call.state = CallModelState::Terminated;
    call::testkit::stage_leg(&mut call.a_leg, call::LegState::Terminated);
    *call.a_leg.invite_final_sent_mut() = Some(480);
    *call.a_leg.invite_rejection_mut() = Some(call::RetainedEmission::on_trigger(
        refused.image().to_vec(),
        (src().ip().to_string(), src().port()),
        call::Repeated::response("INVITE", 480),
    ));
    call::helpers::record_termination(&mut call, 0, TerminationCause::RemoteFinal, None);
    Enveloped::new(call, Some(CallTopology::new("w0", "w1", 2, 2)))
}

/// The backup's ending of the parked call reaches this node's store, its
/// ladder admitting every INVITE.
async fn ended_by_the_backup(s: &Scene) {
    let ctx = s.n.core.router_ctx();
    let never_shedding =
        B2buaConfig { overload_panic_elu_threshold: f64::INFINITY, ..Default::default() };
    ctx.overload.configure_admission(&never_shedding);
    let call_ref = &s.call.call_ref;
    let ended = rejected_by_the_backup(ctx.state.peek(call_ref).expect("parked"));
    let keys = call::call_index_keys(&ended.call);
    let (pri, opts) = (PartitionRole::Primary, PutOpts::default());
    let put = s.n.store.put_call(pri, "w0", call_ref, body(&ended), &keys, 60_000, 2, 2, &opts);
    put.await.expect("the ended body is stored");
}

#[tokio::test(start_paused = true)]
async fn a_copy_after_the_backup_ended_the_parked_call_draws_the_recorded_final() {
    let s = Scene::parked().await;
    s.retransmit().await;
    let early = s.finals().await;
    assert!(early.is_empty(), "nothing answers the copy while parked: {early:?}");

    let ctx = s.n.core.router_ctx();
    let call_ref = &s.call.call_ref;
    ended_by_the_backup(&s).await;
    reconcile_reverse_flush(ctx, call_ref).await;
    sip_clock::testkit::settle().await;
    assert!(!ctx.state.contains(call_ref), "the parked call ended");

    s.open();
    tokio::time::sleep(Duration::from_millis(100)).await;
    s.retransmit().await;
    s.answered_once("SIP/2.0 480").await;
    assert_eq!(s.asked.load(Ordering::SeqCst), 0, "no decision is asked");
    s.no_new_call(1).await;
}

/// The ending is met while a copy of the caller's INVITE waits for its turn,
/// its transaction holding the INVITE's identity unanswered: it takes the
/// recorded final, and its turn sends no other. A guard.
#[tokio::test(start_paused = true)]
async fn a_copy_waiting_as_the_parked_call_ends_is_answered_with_the_recorded_final() {
    let s = Scene::parked().await;
    let ctx = s.n.core.router_ctx().clone();
    let call_ref = s.call.call_ref.clone();
    ended_by_the_backup(&s).await;
    let ahead = ctx.state.lock(&call_ref).await;
    let ending = tokio::spawn({
        let (ctx, call_ref) = (ctx.clone(), call_ref.clone());
        async move { reconcile_reverse_flush(&ctx, &call_ref).await }
    });
    sip_clock::testkit::settle().await;
    s.retransmit().await;
    drop(ahead);
    ending.await.expect("the ending is met");
    assert!(!ctx.state.contains(&call_ref), "the parked call ended");

    s.answered_once("SIP/2.0 480").await;
    assert_eq!(s.asked.load(Ordering::SeqCst), 0, "no decision is asked");
    s.no_new_call(1).await;
}

/// Another bulk reclaim runs while the call waits behind the closed gate, its
/// backup's ending stored and the reconcile of that ending held.
async fn a_second_bulk_reclaim_over_the_ending() -> Scene {
    let s = Scene::parked().await;
    ended_by_the_backup(&s).await;
    let sender = s.n.core.fail_back_sender().expect("a wired node");
    let straggler = crate::router::ReplCommand::ReclaimCall(s.call.call_ref.clone());
    sender.send(straggler).unwrap();
    sip_clock::testkit::settle().await;
    s.reclaim().await;
    s
}

#[tokio::test(start_paused = true)]
async fn the_stored_ending_outlives_a_second_bulk_reclaim() {
    let s = a_second_bulk_reclaim_over_the_ending().await;
    let ctx = s.n.core.router_ctx();
    let (stored, _) = ctx.state.peek_reclaimable_raw(&s.call.call_ref).await.expect("stored");
    assert_eq!(stored.call.state, CallModelState::Terminated, "the backup's ending stands");
}

#[tokio::test(start_paused = true)]
async fn a_call_ended_under_a_second_bulk_reclaim_asks_nothing() {
    let s = a_second_bulk_reclaim_over_the_ending().await;
    s.open();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(s.asked.load(Ordering::SeqCst), 0, "no decision for a call that ended");
    let cdrs = s.n.cdr.snapshot();
    let causes: Vec<_> = cdrs.iter().map(|c| c.termination.as_ref().map(|t| t.cause)).collect();
    assert_eq!(causes, [Some(TerminationCause::RemoteFinal)], "the CDR of the backup's ending");
}

/// A second bulk reclaim whose park of the call waits for the turn holding its
/// lock finds it parked: the backup heard of it already.
#[tokio::test(start_paused = true)]
async fn a_second_bulk_reclaim_writes_a_parked_call_no_more() {
    let s = Scene::parked().await;
    let ctx = s.n.core.router_ctx();
    let written = || {
        let held = ctx.state.peek_enveloped(&s.call.call_ref).expect("resident");
        held.topology.expect("a replicated call").gen
    };
    let once = written();
    let held = ctx.state.lock(&s.call.call_ref).await;
    s.reclaim().await;
    drop(held);
    sip_clock::testkit::settle().await;
    assert!(ctx.state.is_parked(&s.call.call_ref), "parked behind the gate");
    assert_eq!(written(), once, "no second write");
    s.answered_by_the_armed_call().await;
}
