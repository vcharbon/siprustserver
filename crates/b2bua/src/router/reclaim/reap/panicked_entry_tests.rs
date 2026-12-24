//! The outbox entry of an expired body's end has a panic boundary of its own
//! (ADR-0055 §3), inside the reap's (ADR-0051 §5): a panic in it is counted
//! there alone, the reap goes on, and the body's end is not paid twice.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use sip_net_testkit::SimulatedSignalingNetwork;

use crate::decision::ScriptedDecisionEngine;
use crate::router::test_support::{answered, node_probed};
use crate::store::{CallStore, PartitionRole, PutOpts};
use crate::turn_probe::{EntryStep, Hold, TurnMark, TurnProbe, TurnProbes};

/// Panics as the first outbox entry releases its limiter keys.
struct PanicsInTheEntry {
    armed: AtomicBool,
}

impl TurnProbe for PanicsInTheEntry {
    fn reached(&self, _mark: &TurnMark<'_>) -> Option<Hold> {
        None
    }

    fn entry_step(&self, _node: &str, _call_ref: &str, step: EntryStep) {
        let picked = step == EntryStep::LimiterRelease && self.armed.swap(false, Ordering::SeqCst);
        assert!(!picked, "probe: panic in the entry");
    }
}

#[tokio::test(start_paused = true)]
async fn a_panic_in_the_entry_of_a_ghost_s_end_is_counted_once() {
    let net = SimulatedSignalingNetwork::new(1);
    let decision = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.2", 9));
    let probes = TurnProbes::new(Arc::new(PanicsInTheEntry { armed: AtomicBool::new(true) }));
    let tune = |c: &mut crate::config::B2buaConfig| c.reaper_sweep_interval_sec = 1;
    let n = node_probed(&net, "w1", decision, tune, Vec::new(), probes).await;
    let ctx = n.core.router_ctx();
    ctx.limiter.hold_releases();
    n.membership.add(topology::Peer::new("w0", "w0"));
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut call = answered("w0", "w1", "ghost");
    call.limiter.owe_release();
    let body = crate::store::envelope::placed_body(&call).unwrap();
    let keys = call::call_index_keys(&call);
    let (r, bak, opts) = (&call.call_ref, PartitionRole::Backup, PutOpts::default());
    n.store.put_call(bak, "w0", r, body, &keys, 1_000, 1, 0, &opts).await.unwrap();
    n.membership.remove("w0");
    tokio::time::sleep(Duration::from_secs(3)).await;

    assert_eq!(n.metrics.handler_panics_total(), 1, "counted by the entry");
    assert_eq!(n.metrics.replica_reap_panics_total(), 0, "and not by the reap");
    assert_eq!(n.cdr.snapshot().len(), 1, "one CDR");
    assert_eq!(n.metrics.repl_terminal_lost_total(), 0, "none is counted lost");
    assert_eq!(ctx.limiter.waiting_keys(), [call.limiter.key().to_string()], "its key");
    assert_eq!(ctx.state.active_count(), 0, "no copy is left");
    assert_eq!(ctx.state.lock_count(), 0, "no lock entry is left behind");
}
