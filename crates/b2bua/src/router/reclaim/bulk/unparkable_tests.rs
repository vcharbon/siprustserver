//! What a stored call that cannot be parked (ADR-0051 §5) is owed, whatever
//! step of its ending panics: its CDR, the release of its limiter key and its
//! delete, here and at its backup. A body whose read panics holds no call to
//! end: its CDR is counted lost and its record left to its TTL.

use std::collections::VecDeque;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use call::{Call, CallModelState, TerminationCause};
use repl_net::frame::{Frame, Op, Partition, Watermark};
use sip_net_testkit::SimulatedSignalingNetwork;

use crate::decision::ScriptedDecisionEngine;
use crate::router::test_support::{answered, node_probed, Node};
use crate::router::ReplCommand;
use crate::store::{envelope, CallStore, PartitionRole, PutOpts};
use crate::turn_probe::{Hold, SharedStep, TurnMark, TurnProbe, TurnProbes};

const PRI: PartitionRole = PartitionRole::Primary;

/// The steps of a stored call's restore, and of its ending.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Park,
    Insert,
    Placed,
    Unparkable,
}

/// Panics at each of the steps it holds, in turn.
struct PanicsAt(Mutex<VecDeque<Step>>);

impl TurnProbe for PanicsAt {
    fn reached(&self, _mark: &TurnMark<'_>) -> Option<Hold> {
        None
    }

    fn shared_step(&self, _node: &str, step: SharedStep<'_>) {
        let step = match step {
            SharedStep::Park(_) => Step::Park,
            SharedStep::Insert(_) => Step::Insert,
            SharedStep::Placed(_) => Step::Placed,
            SharedStep::Unparkable(_) => Step::Unparkable,
            _ => return,
        };
        let mut next = self.0.lock().unwrap_or_else(|held| held.into_inner());
        let picked = next.front() == Some(&step);
        if picked {
            next.pop_front();
        }
        drop(next);
        assert!(!picked, "probe: panic at {step:?}");
    }
}

/// The node `w0`, `call` alone in its partition, written `skew_ms` behind this
/// node's clock and backed up on `w1`, and `cdr_panics` CDR writes to panic.
async fn holding(call: &Call, skew_ms: i64, cdr_panics: usize, steps: &[Step]) -> Node {
    let net = SimulatedSignalingNetwork::new(1);
    let decision = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.2", 9));
    let probe = PanicsAt(Mutex::new(steps.iter().copied().collect()));
    let probes = TurnProbes::new(Arc::new(probe));
    let n = node_probed(&net, "w0", decision, |_| {}, Vec::new(), probes).await;
    n.core.router_ctx().limiter.hold_releases();
    n.cdr_panics.store(cdr_panics, Ordering::SeqCst);
    let body = envelope::placed_body(call).expect("a placed body");
    let keys = call::call_index_keys(call);
    let origin_now_ms = Some(n.clock.now_ms() - skew_ms);
    let opts = PutOpts { origin_now_ms, ..Default::default() };
    let put = n.store.put_call(PRI, "w0", &call.call_ref, body, &keys, 600_000, 1, 0, &opts);
    put.await.expect("the body is stored");
    n
}

/// The node's reboot reclaim ran over its partition.
async fn reclaimed(n: &Node) {
    let sender = n.core.fail_back_sender().expect("a wired node");
    sender.send(ReplCommand::ReclaimAll).expect("the router runs");
    tokio::time::sleep(Duration::from_millis(100)).await;
}

/// What the ending of a stored call left.
#[derive(Debug, PartialEq, Eq)]
struct Left {
    stored: bool,
    /// Its backup hears of the delete.
    deleted_at_backup: bool,
    key_released: bool,
    cdrs: usize,
    counted_lost: u64,
}

const ENDED: Left =
    Left { stored: false, deleted_at_backup: true, key_released: true, cdrs: 1, counted_lost: 0 };

async fn left_of(n: &Node, call: &Call) -> Left {
    let ctx = n.core.router_ctx();
    assert!(!ctx.state.contains(&call.call_ref), "no copy is left");
    assert_eq!(ctx.state.lock_count(), 0, "no lock entry is left behind");
    assert_eq!(n.metrics.timer_live(), 0, "no timer is left behind");
    assert!(!ctx.dispatcher.has_queue(&call.call_ref), "no queue is left behind");
    let since = Watermark::new(0, 0);
    let log = n.store.changelog();
    let frames = log.drain_since("w1", Partition::Bak, since, 100, &*n.store, PRI, "w0").await;
    let deletes = |frame: &Frame| matches!(frame, Frame::Data { op: Op::Delete, call_ref, .. } if *call_ref == call.call_ref);
    Left {
        stored: ctx.state.partition_refs(PRI, "w0").contains(&call.call_ref),
        deleted_at_backup: frames.iter().any(deletes),
        key_released: ctx.limiter.waiting_keys().contains(&call.limiter.key().to_string()),
        cdrs: n.cdr.snapshot().iter().filter(|c| c.call_ref == call.call_ref).count(),
        counted_lost: n.metrics.repl_terminal_lost_total(),
    }
}

fn counted_on_the_limiter() -> Call {
    let mut call = answered("w0", "w1", "unparkable");
    call.limiter.owe_release();
    call
}

#[tokio::test(start_paused = true)]
async fn a_call_whose_insert_always_panics_is_ended() {
    let call = counted_on_the_limiter();
    let n = holding(&call, 0, 0, &[Step::Insert; 9]).await;
    reclaimed(&n).await;
    assert!(n.metrics.handler_panics_total() >= 2, "both tries panicked");
    assert_eq!(left_of(&n, &call).await, ENDED);
}

/// The CDR write of the ending panics too: that CDR alone is lost, and counted.
#[tokio::test(start_paused = true)]
async fn an_unparkable_call_whose_cdr_write_panics_loses_that_alone() {
    let call = counted_on_the_limiter();
    let n = holding(&call, 0, 1, &[Step::Park; 2]).await;
    reclaimed(&n).await;
    assert_eq!(left_of(&n, &call).await, Left { cdrs: 0, counted_lost: 1, ..ENDED });
}

#[tokio::test(start_paused = true)]
async fn a_call_whose_read_panics_too_has_its_cdr_counted_lost() {
    let call = counted_on_the_limiter();
    let n = holding(&call, 0, 0, &[Step::Park, Step::Park, Step::Unparkable]).await;
    reclaimed(&n).await;
    let kept = Left {
        stored: true,
        deleted_at_backup: false,
        key_released: false,
        cdrs: 0,
        counted_lost: 1,
    };
    assert_eq!(left_of(&n, &call).await, kept);
}

/// The copy a panicked park made resident is a body to end when the stored one
/// does not read.
#[tokio::test(start_paused = true)]
async fn a_placed_call_whose_read_panics_is_ended_from_its_copy() {
    let call = counted_on_the_limiter();
    let n = holding(&call, 0, 0, &[Step::Park, Step::Placed, Step::Unparkable]).await;
    reclaimed(&n).await;
    assert_eq!(left_of(&n, &call).await, ENDED);
}

/// `call` ended by its caller's BYE, `state` of the way.
fn hung_up(mut call: Call, state: CallModelState) -> Call {
    call.state = state;
    call::helpers::record_termination(&mut call, 0, TerminationCause::RemoteBye, None);
    call
}

/// The CDR write of the discharge of a call stored `state` panics once: the
/// call is ended at once, neither parked nor armed, its CDR stating its end.
async fn ended_at_once(state: CallModelState) {
    let call = hung_up(counted_on_the_limiter(), state);
    let n = holding(&call, 0, 1, &[]).await;
    reclaimed(&n).await;
    assert_eq!(n.cdr_panics.load(Ordering::SeqCst), 0, "the discharge panicked");
    assert_eq!(left_of(&n, &call).await, ENDED);
    assert_eq!(n.metrics.handler_panics_total(), 1, "counted once");
    let cause = n.cdr.snapshot()[0].termination.as_ref().map(|t| t.cause);
    assert_eq!(cause, Some(TerminationCause::RemoteBye), "its own end");
}

#[tokio::test(start_paused = true)]
async fn a_call_mid_teardown_whose_discharge_panics_once_is_ended_at_once() {
    ended_at_once(CallModelState::Terminating).await;
}

#[tokio::test(start_paused = true)]
async fn an_ended_call_whose_cdr_write_panics_once_keeps_its_cdr() {
    ended_at_once(CallModelState::Terminated).await;
}

/// The CDR of a body another node wrote states its instants in this node's
/// frame (ADR-0055 §9).
#[tokio::test(start_paused = true)]
async fn the_cdr_of_an_unparkable_call_is_on_this_node_s_clock() {
    const SKEW_MS: i64 = 5_000;
    let call = counted_on_the_limiter();
    let n = holding(&call, SKEW_MS, 0, &[Step::Park; 2]).await;
    reclaimed(&n).await;
    let created: Vec<i64> = n.cdr.snapshot().iter().map(|c| c.created_at).collect();
    assert_eq!(created, [call.created_at + SKEW_MS]);
}
