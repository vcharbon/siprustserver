//! The judgement of an expired body's primary panics (ADR-0051 §5): the body
//! is taken for one whose primary may still serve the call, and the pass goes
//! on.

use std::sync::Arc;
use std::time::Duration;

use sip_net_testkit::SimulatedSignalingNetwork;

use crate::decision::ScriptedDecisionEngine;
use crate::router::test_support::{answered, node_probed};
use crate::store::{CallStore, PartitionRole, PutOpts};
use crate::turn_probe::{Hold, SharedStep, TurnMark, TurnProbe, TurnProbes};

struct PanicsInTheJudgement;

impl TurnProbe for PanicsInTheJudgement {
    fn reached(&self, _mark: &TurnMark<'_>) -> Option<Hold> {
        None
    }

    fn shared_step(&self, _node: &str, step: SharedStep<'_>) {
        let picked = matches!(step, SharedStep::Judge(r) if r.contains("poisoned"));
        assert!(!picked, "probe: panic in the judgement");
    }
}

/// Of three ghosts of a departed primary, the one whose judgement panics is
/// left alone, as a call its primary may serve is, and the others are ended.
#[tokio::test(start_paused = true)]
async fn a_ghost_whose_judgement_panics_is_left_alone() {
    let net = SimulatedSignalingNetwork::new(1);
    let decision = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.2", 9));
    let tune = |c: &mut crate::config::B2buaConfig| c.reaper_sweep_interval_sec = 1;
    let probes = TurnProbes::new(Arc::new(PanicsInTheJudgement));
    let n = node_probed(&net, "w1", decision, tune, Vec::new(), probes).await;
    let ctx = n.core.router_ctx();
    ctx.limiter.hold_releases();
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
    tokio::time::sleep(Duration::from_secs(3)).await;
    let mut released = ctx.limiter.waiting_keys();
    released.sort();
    let key = |cid| answered("w0", "w1", cid).limiter.key().to_string();
    assert_eq!(released, [key("ahead"), key("zlast")]);
    assert_eq!(n.cdr.snapshot().len(), 2, "the CDRs of the others alone");
    assert_eq!(n.metrics.replica_reap_panics_total(), 1);
    assert_eq!(ctx.state.active_count(), 0, "no copy is left");
}
