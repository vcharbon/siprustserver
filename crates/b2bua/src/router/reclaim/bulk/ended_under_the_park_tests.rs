//! The backup's ending of a call reaches this node's store while the bulk
//! reclaim parks that call: the park reads the body once and holds the router
//! loop for nothing, its announce leaves the stored ending as it is, and the
//! call meets it, whether or not a command follows the ending. The call ends
//! once.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use call::{CallModelState, TerminationCause};
use sip_net_testkit::SimulatedSignalingNetwork;

use super::deferred_copy_tests::Scene;
use super::ended_while_parked_tests::rejected_by_the_backup;
use super::settled_behind_the_thaw_tests::OPTIONS;
use crate::decision::ScriptedDecisionEngine;
use crate::repl::ReplicatingCallStore;
use crate::router::reclaim::tests::{answered, body};
use crate::router::test_support::node_probed;
use crate::router::ReplCommand;
use crate::store::{CallStore, Enveloped, PartitionRole, PutOpts};
use crate::turn_probe::{Hold, SharedStep, TurnMark, TurnProbe, TurnProbes};

/// The steps of a park, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Park,
    Insert,
    Placed,
}

/// Stores the backup's ending of the call as its park reaches the step `at`.
struct EndsAt {
    at: Step,
    ending: OnceLock<(Arc<ReplicatingCallStore>, Enveloped)>,
}

impl TurnProbe for EndsAt {
    fn reached(&self, _mark: &TurnMark<'_>) -> Option<Hold> {
        None
    }

    fn shared_step(&self, _node: &str, step: SharedStep<'_>) {
        let step = match step {
            SharedStep::Park(_) => Step::Park,
            SharedStep::Insert(_) => Step::Insert,
            SharedStep::Placed(_) => Step::Placed,
            _ => return,
        };
        let Some((store, ended)) = self.ending.get().filter(|_| step == self.at) else { return };
        let (call_ref, keys) = (&ended.call.call_ref, call::call_index_keys(&ended.call));
        let (pri, opts) = (PartitionRole::Primary, PutOpts::default());
        let put = store.write_put(pri, "w0", call_ref, body(ended), &keys, 60_000, 2, 2, &opts);
        put.expect("the ended body is stored");
    }
}

/// A node behind its closed gate whose reboot reclaim parked an undecided
/// call, the backup's ending stored as the park reached a step.
struct Ended {
    s: Scene,
    /// The catch-up the backup owes, when it is unanswered.
    asked: Option<u64>,
}

impl Ended {
    async fn at(step: Step, unanswered: bool) -> Self {
        let probe = Arc::new(EndsAt { at: step, ending: OnceLock::new() });
        let s = Scene::probed_closed(TurnProbes::new(probe.clone())).await;
        s.record_arrives().await;
        let ended = rejected_by_the_backup(s.call.clone());
        let _ = probe.ending.set((s.n.store.clone(), ended));
        let fence = s.n.core.router_ctx().thaw.clone().expect("a replicating node");
        let asked = unanswered.then(|| fence.stream_opening("w1"));
        s.reclaim().await;
        Self { s, asked }
    }

    async fn stored_state(&self) -> Option<CallModelState> {
        let stored = self.s.n.core.router_ctx().state.peek_reclaimable_raw(&self.s.call.call_ref);
        stored.await.map(|(copy, _)| copy.call.state)
    }

    /// The backup's answer to the catch-up reaches the node, behind the
    /// command its ending draws, and the gate opens: the call ends, its caller
    /// drawing the final the backup recorded, one CDR and nothing left.
    async fn ends_once(&self) {
        let s = &self.s;
        let sender = s.n.core.fail_back_sender().expect("a wired node");
        sender.send(ReplCommand::ReclaimCall(s.call.call_ref.clone())).unwrap();
        if let Some(asked) = self.asked {
            sender.send(ReplCommand::CaughtUp { peer: "w1".into(), asked }).unwrap();
        }
        sip_clock::testkit::settle().await;
        s.open();
        tokio::time::sleep(Duration::from_millis(500)).await;
        let ctx = s.n.core.router_ctx();
        assert!(!ctx.state.contains(&s.call.call_ref), "the call ended");
        let cdrs = s.n.cdr.snapshot();
        let causes: Vec<_> = cdrs.iter().map(|c| c.termination.as_ref().map(|t| t.cause)).collect();
        assert_eq!(causes, [Some(TerminationCause::RemoteFinal)], "the backup's ending");
        s.no_new_call(1).await;
        assert!(!ctx.dispatcher.has_queue(&s.call.call_ref), "no queue is left behind");
    }
}

/// The loop answers a probe while the backup's catch-up is unanswered.
#[tokio::test(start_paused = true)]
async fn a_park_whose_call_is_ended_meanwhile_does_not_hold_the_loop() {
    let e = Ended::at(Step::Park, true).await;
    e.s.send(OPTIONS.as_bytes()).await;
    let answers = e.s.finals().await;
    assert_eq!(answers.len(), 1, "the loop answers meanwhile: {answers:?}");
    assert!(answers[0].contains("CSeq: 1 OPTIONS"), "{answers:?}");
    e.ends_once().await;
}

/// The loop enters no wait on the call's behalf.
#[tokio::test(start_paused = true)]
async fn a_park_whose_call_is_ended_meanwhile_waits_on_nothing_of_the_call() {
    let mut e = Ended::at(Step::Park, true).await;
    let waits = e.s.n.take_violations();
    let heads: Vec<_> = waits.iter().filter_map(|w| w.lines().next()).collect();
    assert!(heads.is_empty(), "{heads:?}");
}

/// The announce of a parked call writes over no ending stored since its read.
#[tokio::test(start_paused = true)]
async fn an_ending_stored_before_the_announce_stands_and_ends_the_call_once() {
    for step in [Step::Insert, Step::Placed] {
        let e = Ended::at(step, false).await;
        let stored = e.stored_state().await;
        assert_eq!(stored, Some(CallModelState::Terminated), "{step:?}: the ending stands");
        e.ends_once().await;
    }
}

/// An ending a bootstrap scan stores draws no command, and an answered call
/// may take no turn for long: the refused announce asks for the meeting, which
/// waits for the gate as every reclaim does.
#[tokio::test(start_paused = true)]
async fn an_ending_a_scan_stores_before_the_announce_ends_an_answered_call() {
    let probe = Arc::new(EndsAt { at: Step::Placed, ending: OnceLock::new() });
    let net = SimulatedSignalingNetwork::new(1);
    let decision = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.2", 9));
    let probes = TurnProbes::new(probe.clone());
    let n = node_probed(&net, "w0", decision, |_| {}, Vec::new(), probes).await;
    n.membership.set_conditions("w0", false, false);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let written = answered(1, 1, CallModelState::Active);
    let (call_ref, keys) = (&written.call.call_ref, call::call_index_keys(&written.call));
    let (pri, opts) = (PartitionRole::Primary, PutOpts::default());
    let put = n.store.put_call(pri, "w0", call_ref, body(&written), &keys, 60_000, 1, 1, &opts);
    put.await.expect("the body is stored");
    let _ = probe.ending.set((n.store.clone(), answered(2, 2, CallModelState::Terminated)));

    let sender = n.core.fail_back_sender().expect("a wired node");
    sender.send(ReplCommand::ReclaimAll).unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let state = &n.core.router_ctx().state;
    assert!(state.is_parked(call_ref), "the gate holds the meeting");
    assert!(n.cdr.snapshot().is_empty(), "the call has not ended yet");

    n.membership.set_conditions("w0", true, false);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!state.contains(call_ref), "the call ends with no turn of its own");
    let cdrs = n.cdr.snapshot();
    let causes: Vec<_> = cdrs.iter().map(|c| c.termination.as_ref().map(|t| t.cause)).collect();
    assert_eq!(causes, [Some(TerminationCause::RemoteBye)], "the backup's ending");
    assert!(!n.core.router_ctx().dispatcher.has_queue(call_ref), "no queue is left behind");
}
