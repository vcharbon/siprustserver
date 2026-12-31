//! The backup's ending of a call reaches this node's store while the bulk
//! reclaim parks that call, and the backup never answers the catch-up this
//! node owes: the loop goes on answering, and the call ends once as the
//! catch-up's bound passes.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use call::TerminationCause;
use tokio::time::Instant;

use super::deferred_copy_tests::Scene;
use super::ended_while_parked_tests::rejected_by_the_backup;
use super::settled_behind_the_thaw_tests::OPTIONS;
use crate::repl::{ReplicatingCallStore, ThawBounds};
use crate::router::reclaim::tests::body;
use crate::router::ReplCommand;
use crate::store::{Enveloped, PartitionRole, PutOpts};
use crate::turn_probe::{Hold, SharedStep, TurnMark, TurnProbe, TurnProbes};

/// Stores the backup's ending of the call as its park begins.
#[derive(Default)]
struct EndsAtThePark(OnceLock<(Arc<ReplicatingCallStore>, Enveloped)>);

impl TurnProbe for EndsAtThePark {
    fn reached(&self, _mark: &TurnMark<'_>) -> Option<Hold> {
        None
    }

    fn shared_step(&self, _node: &str, step: SharedStep<'_>) {
        let (SharedStep::Park(_), Some((store, ended))) = (step, self.0.get()) else { return };
        let (call_ref, keys) = (&ended.call.call_ref, call::call_index_keys(&ended.call));
        let (pri, opts) = (PartitionRole::Primary, PutOpts::default());
        let put = store.write_put(pri, "w0", call_ref, body(ended), &keys, 60_000, 2, 2, &opts);
        put.expect("the ended body is stored");
    }
}

#[tokio::test(start_paused = true)]
async fn a_call_ended_under_its_park_ends_once_with_no_answer_of_its_backup() {
    let probe = Arc::new(EndsAtThePark::default());
    let s = Scene::probed_closed(TurnProbes::new(probe.clone())).await;
    s.record_arrives().await;
    let _ = probe.0.set((s.n.store.clone(), rejected_by_the_backup(s.call.clone())));
    let ctx = s.n.core.router_ctx();
    let fence = ctx.thaw.clone().expect("a replicating node");
    fence.stream_opening("w1");
    let bound = Instant::now() + ThawBounds::default().catch_up;
    s.reclaim().await;
    let sender = s.n.core.fail_back_sender().expect("a wired node");
    sender.send(ReplCommand::ReclaimCall(s.call.call_ref.clone())).unwrap();
    s.open();
    s.send(OPTIONS.as_bytes()).await;
    let answers = s.finals().await;
    assert!(answers.iter().any(|a| a.contains("CSeq: 1 OPTIONS")), "{answers:?}");
    assert!(Instant::now() < bound, "answered inside the catch-up's bound");
    assert!(s.n.cdr.snapshot().is_empty(), "the ending waits for the backup");

    tokio::time::sleep_until(bound + Duration::from_millis(500)).await;
    assert!(!ctx.state.contains(&s.call.call_ref), "the call ended");
    let cdrs = s.n.cdr.snapshot();
    let causes: Vec<_> = cdrs.iter().map(|c| c.termination.as_ref().map(|t| t.cause)).collect();
    assert_eq!(causes, [Some(TerminationCause::RemoteFinal)], "the backup's ending");
    s.no_new_call(1).await;
    assert!(!ctx.dispatcher.has_queue(&s.call.call_ref), "no queue is left behind");
}
