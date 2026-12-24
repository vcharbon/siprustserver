//! What a stored call ended by a panic of its reclaim (ADR-0051 §5) leaves.
//! One that already ended, whose discharge panics once its end is written: the
//! copy that discharge made resident is released with the record, and no
//! second park takes it for a call to arm. One still undecided: the key its
//! admit may hold is released, and its caller is refused (ADR-0022), unless she
//! CANCELed her INVITE.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use call::TerminationCause;
use sip_net_testkit::SimulatedSignalingNetwork;

use super::deferred_copy_tests::Scene;
use crate::decision::ScriptedDecisionEngine;
use crate::router::test_support::{answered, node_probed, put_body};
use crate::router::ReplCommand;
use crate::store::PartitionRole;
use crate::turn_probe::{Hold, SharedStep, TurnMark, TurnPoint, TurnProbe, TurnProbes};

/// Panics at the first write a turn logs.
struct PanicsOnceLogged {
    armed: AtomicBool,
}

impl TurnProbe for PanicsOnceLogged {
    fn reached(&self, mark: &TurnMark<'_>) -> Option<Hold> {
        let picked = mark.point == TurnPoint::Logged && self.armed.swap(false, Ordering::SeqCst);
        assert!(!picked, "probe: panic in the discharge");
        None
    }
}

struct PanicsOnEveryPark;

impl TurnProbe for PanicsOnEveryPark {
    fn reached(&self, _mark: &TurnMark<'_>) -> Option<Hold> {
        None
    }

    fn shared_step(&self, _node: &str, step: SharedStep<'_>) {
        assert!(!matches!(step, SharedStep::Park(_)), "probe: panic in the park");
    }
}

#[tokio::test(start_paused = true)]
async fn an_undecided_call_that_cannot_be_parked_is_refused() {
    let s = Scene::probed(TurnProbes::new(Arc::new(PanicsOnEveryPark))).await;
    let ctx = s.n.core.router_ctx();
    ctx.limiter.hold_releases();
    s.record_arrives().await;
    s.reclaim().await;
    s.answered_once("SIP/2.0 503 Service Unavailable").await;
    assert_eq!(s.asked.load(Ordering::SeqCst), 0, "no decision is asked");
    assert_eq!(ctx.limiter.waiting_keys(), [s.call.limiter.key().to_string()]);
    s.no_new_call(1).await;
}

/// Her copy waits on the call's queue, behind the park a turn's lock deferred.
#[tokio::test(start_paused = true)]
async fn a_copy_behind_a_park_that_always_panics_draws_the_one_refusal() {
    let mut s = Scene::probed(TurnProbes::new(Arc::new(PanicsOnEveryPark))).await;
    s.record_arrives().await;
    s.hold().await;
    s.reclaim().await;
    s.retransmit().await;
    s.let_go().await;
    s.answered_once("SIP/2.0 503 Service Unavailable").await;
    s.no_new_call(1).await;
}

/// The caller CANCELed the setup, and had her 487 from the node that took it.
#[tokio::test(start_paused = true)]
async fn a_cancelled_setup_that_cannot_be_parked_sends_nothing() {
    let mut s = Scene::probed(TurnProbes::new(Arc::new(PanicsOnEveryPark))).await;
    s.call.setup_cancelled = true;
    s.record_arrives().await;
    s.reclaim().await;
    let finals = s.finals().await;
    assert!(finals.is_empty(), "nothing is sent: {finals:?}");
    s.no_new_call(1).await;
}

#[tokio::test(start_paused = true)]
async fn an_ended_call_whose_discharge_panics_is_released() {
    let net = SimulatedSignalingNetwork::new(1);
    let decision = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.2", 9));
    let probes = TurnProbes::new(Arc::new(PanicsOnceLogged { armed: AtomicBool::new(true) }));
    let n = node_probed(&net, "w0", decision, |_| {}, Vec::new(), probes).await;
    let ctx = n.core.router_ctx();
    ctx.limiter.hold_releases();
    let mut call = answered("w0", "w1", "ended");
    call.limiter.owe_release();
    call::testkit::stage_leg(&mut call.a_leg, call::LegState::Terminated);
    call.state = call::CallModelState::Terminated;
    call::helpers::record_termination(&mut call, 0, TerminationCause::RemoteBye, None);
    put_body(&n.store, PartitionRole::Primary, "w0", &call).await;
    let sender = n.core.fail_back_sender().expect("a wired node");
    sender.send(ReplCommand::ReclaimAll).unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;

    assert_eq!(n.metrics.handler_panics_total(), 1, "the panic is counted once");
    assert!(!ctx.state.contains(&call.call_ref), "no copy is left");
    assert!(ctx.state.partition_refs(PartitionRole::Primary, "w0").is_empty(), "nor its record");
    assert_eq!(ctx.limiter.waiting_keys(), [call.limiter.key().to_string()]);
    let cdrs = n.cdr.snapshot();
    let causes: Vec<_> = cdrs.iter().map(|c| c.termination.as_ref().map(|t| t.cause)).collect();
    assert_eq!(causes, [Some(TerminationCause::RemoteBye)], "its one CDR");
    assert_eq!(ctx.state.lock_count(), 0, "no lock entry is left behind");
    assert!(!ctx.dispatcher.has_queue(&call.call_ref), "no queue is left behind");
}
