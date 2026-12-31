//! A body whose read panics costs the survivor's pass that one call: the
//! others are marked due by the same pass, and the next one tries it again.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use call::CallModelState;
use sip_net_testkit::SimulatedSignalingNetwork;

use super::pass;
use super::tests::call_of;
use crate::decision::ScriptedDecisionEngine;
use crate::router::test_support::{node_probed, put_body};
use crate::store::PartitionRole;
use crate::turn_probe::{Hold, SharedStep, TurnMark, TurnProbe, TurnProbes};

/// Panics on the first body the pass reads.
#[derive(Default)]
struct PanicsOnTheFirst(AtomicBool);

impl TurnProbe for PanicsOnTheFirst {
    fn reached(&self, _mark: &TurnMark<'_>) -> Option<Hold> {
        None
    }

    fn shared_step(&self, _node: &str, step: SharedStep<'_>) {
        let first = matches!(step, SharedStep::Refresh(_)) && !self.0.swap(true, Ordering::SeqCst);
        assert!(!first, "probe: the read of the body panics");
    }
}

#[tokio::test(start_paused = true)]
async fn a_body_whose_read_panics_keeps_no_other_call_from_its_refresh() {
    const CALLS: usize = 5;
    let net = SimulatedSignalingNetwork::new(1);
    let decision = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.2", 9));
    let probes = TurnProbes::new(Arc::new(PanicsOnTheFirst::default()));
    let n = node_probed(&net, "w1", decision, |_| {}, Vec::new(), probes).await;
    let ctx = n.core.router_ctx().clone();
    n.membership.add(topology::Peer::new("w0", "w0"));
    tokio::time::sleep(Duration::from_millis(500)).await;
    n.membership.remove("w0");
    tokio::time::sleep(Duration::from_millis(500)).await;
    for i in 0..CALLS {
        let call = call_of("w0", &format!("quiet-{i}"), CallModelState::Active, true);
        put_body(&n.store, PartitionRole::Backup, "w0", &call).await;
    }

    let _ = tokio::spawn(pass(ctx.clone(), Duration::ZERO)).await;
    assert_eq!(ctx.limiter.refreshes_due(), CALLS - 1, "every call but the one that panicked");
    assert_eq!(n.metrics.contained_panics_total(), 1, "the panic is counted");
    let _ = tokio::spawn(pass(ctx.clone(), Duration::ZERO)).await;
    assert_eq!(ctx.limiter.refreshes_due(), CALLS, "and that one by the next pass");
}
