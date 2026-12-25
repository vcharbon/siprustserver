//! The judgement of an expired body's primary panics (ADR-0051 §5): it is made
//! once more. A body whose judgement panics twice is taken for one whose
//! primary may still serve the call, its CDR counted lost, and the pass goes
//! on.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use sip_net_testkit::SimulatedSignalingNetwork;

use crate::decision::ScriptedDecisionEngine;
use crate::router::test_support::{answered, node_probed, Node};
use crate::store::{CallStore, PartitionRole, PutOpts};
use crate::turn_probe::{Hold, SharedStep, TurnMark, TurnProbe, TurnProbes};

/// Panics in the first `left` judgements of the call whose `callRef` holds
/// `poisoned`.
struct PanicsInTheJudgement {
    left: AtomicUsize,
}

impl TurnProbe for PanicsInTheJudgement {
    fn reached(&self, _mark: &TurnMark<'_>) -> Option<Hold> {
        None
    }

    fn shared_step(&self, _node: &str, step: SharedStep<'_>) {
        let one_less = |left: usize| left.checked_sub(1);
        let picked = matches!(step, SharedStep::Judge(r) if r.contains("poisoned"))
            && self.left.fetch_update(Ordering::SeqCst, Ordering::SeqCst, one_less).is_ok();
        assert!(!picked, "probe: panic in the judgement");
    }
}

/// `w1` once its reap took three expired ghosts of the departed `w0`, the
/// judgement of one of them panicking `times` times.
async fn reaped(times: usize) -> Node {
    let net = SimulatedSignalingNetwork::new(1);
    let decision = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.2", 9));
    let tune = |c: &mut crate::config::B2buaConfig| c.reaper_sweep_interval_sec = 1;
    let probe = PanicsInTheJudgement { left: AtomicUsize::new(times) };
    let probes = TurnProbes::new(Arc::new(probe));
    let n = node_probed(&net, "w1", decision, tune, Vec::new(), probes).await;
    n.core.router_ctx().limiter.hold_releases();
    n.membership.add(topology::Peer::new("w0", "w0"));
    tokio::time::sleep(Duration::from_millis(500)).await;
    for cid in ["ahead", "poisoned", "zlast"] {
        let mut call = answered("w0", "w1", cid);
        call.limiter.owe_release();
        let body = crate::store::envelope::placed_body(&call).unwrap();
        let keys = call::call_index_keys(&call);
        let (r, bak, opts) = (&call.call_ref, PartitionRole::Backup, PutOpts::default());
        n.store.put_call(bak, "w0", r, body, &keys, 1_000, 1, 0, &opts).await.unwrap();
    }
    n.membership.remove("w0");
    tokio::time::sleep(Duration::from_secs(5)).await;
    n
}

fn assert_ended_alone(n: &Node, cids: &[&str]) {
    let ctx = n.core.router_ctx();
    let mut released = ctx.limiter.waiting_keys();
    released.sort();
    let key = |cid: &&str| answered("w0", "w1", cid).limiter.key().to_string();
    assert_eq!(released, cids.iter().map(key).collect::<Vec<_>>(), "their keys are released");
    assert_eq!(n.cdr.snapshot().len(), cids.len(), "their CDRs");
    assert_eq!(ctx.state.active_count(), 0, "no copy is left");
}

#[tokio::test(start_paused = true)]
async fn a_ghost_whose_judgement_panics_once_is_ended() {
    let n = reaped(1).await;
    assert_ended_alone(&n, &["ahead", "poisoned", "zlast"]);
    assert_eq!(n.metrics.replica_reap_panics_total(), 1);
    assert_eq!(n.metrics.repl_terminal_lost_total(), 0, "no CDR is lost");
}

#[tokio::test(start_paused = true)]
async fn a_ghost_whose_judgement_panics_twice_is_left_alone() {
    let n = reaped(2).await;
    assert_ended_alone(&n, &["ahead", "zlast"]);
    assert_eq!(n.metrics.replica_reap_panics_total(), 2);
    assert_eq!(n.metrics.repl_terminal_lost_total(), 1, "its CDR is counted lost");
}
