//! An expired body whose reap panics (ADR-0051 §5): the pass takes the next
//! one, and the body that panicked still has its limiter key released and
//! leaves nothing on the node, its CDR counted lost unless it was written.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use sip_net_testkit::SimulatedSignalingNetwork;

use crate::decision::ScriptedDecisionEngine;
use crate::router::test_support::{answered, node_probed, Node};
use crate::store::{CallStore, PartitionRole, PutOpts};
use crate::turn_probe::{Hold, SharedStep, TurnMark, TurnPoint, TurnProbe, TurnProbes};

/// Panics once in the reap of the call whose `callRef` holds `poisoned`:
/// before it is paid anything, or, `logged`, once its end is written.
struct PanicsInTheReap {
    logged: bool,
    armed: AtomicBool,
}

impl PanicsInTheReap {
    fn meet(&self, logged: bool, call_ref: &str) {
        let picked = logged == self.logged
            && call_ref.contains("poisoned")
            && self.armed.swap(false, Ordering::SeqCst);
        assert!(!picked, "probe: panic in the reap");
    }
}

impl TurnProbe for PanicsInTheReap {
    fn reached(&self, mark: &TurnMark<'_>) -> Option<Hold> {
        if mark.point == TurnPoint::Logged {
            self.meet(true, mark.call_ref);
        }
        None
    }

    fn shared_step(&self, _node: &str, step: SharedStep<'_>) {
        if let SharedStep::Reap(call_ref) = step {
            self.meet(false, call_ref);
        }
    }
}

/// `w1`, whose sweep runs every second, backing up `w0`, a member until the
/// test removes it; its releases stay queued, readable.
async fn backup(logged: bool) -> Node {
    let net = SimulatedSignalingNetwork::new(1);
    let decision = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.2", 9));
    let probes =
        TurnProbes::new(Arc::new(PanicsInTheReap { logged, armed: AtomicBool::new(true) }));
    let tune = |c: &mut crate::config::B2buaConfig| c.reaper_sweep_interval_sec = 1;
    let n = node_probed(&net, "w1", decision, tune, Vec::new(), probes).await;
    n.core.router_ctx().limiter.hold_releases();
    n.membership.add(topology::Peer::new("w0", "w0"));
    tokio::time::sleep(Duration::from_millis(500)).await;
    n
}

/// Store the replica of a call of `w0`'s, counted on the limiter, expiring a
/// second on; `ended` when a node ended it and deferred it to `w0`: its key.
async fn replica(n: &Node, cid: &str, ended: bool) -> String {
    let mut call = answered("w0", "w1", cid);
    call.limiter.owe_release();
    if ended {
        call::testkit::stage_leg(&mut call.a_leg, call::LegState::Terminated);
        call.state = call::CallModelState::Terminated;
        call::helpers::record_termination(&mut call, 0, call::TerminationCause::RemoteBye, None);
    }
    let body = crate::store::envelope::placed_body(&call).unwrap();
    let keys = call::call_index_keys(&call);
    let (r, bak, opts) = (&call.call_ref, PartitionRole::Backup, PutOpts::default());
    n.store.put_call(bak, "w0", r, body, &keys, 1_000, 1, 0, &opts).await.unwrap();
    call.limiter.key().to_string()
}

fn keys_released(n: &Node) -> Vec<String> {
    let mut keys = n.core.router_ctx().limiter.waiting_keys();
    keys.sort();
    keys
}

fn sorted<const N: usize>(mut keys: [String; N]) -> [String; N] {
    keys.sort();
    keys
}

/// The reap panicked once, counted there alone, and nothing is resident.
fn panicked_once_and_nothing_left(n: &Node) {
    assert_eq!(n.metrics.replica_reap_panics_total(), 1, "the panic is counted once");
    let ctx = n.core.router_ctx();
    assert_eq!(ctx.state.active_count(), 0, "no copy is left");
    assert_eq!(ctx.state.lock_count(), 0, "no lock entry is left behind");
    assert_eq!(n.metrics.timer_live(), 0, "no timer is left behind");
}

/// A ghost whose end panics before anything is written: its key is released
/// and its CDR counted lost; the pass ends the ghost behind it.
#[tokio::test(start_paused = true)]
async fn a_ghost_whose_end_panics_stops_no_other() {
    let n = backup(false).await;
    let keys = [
        replica(&n, "ahead", false).await,
        replica(&n, "poisoned", false).await,
        replica(&n, "zlast", false).await,
    ];
    n.membership.remove("w0");
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(keys_released(&n), sorted(keys), "every key is released");
    assert_eq!(n.cdr.snapshot().len(), 2, "the CDRs of the two others");
    assert_eq!(n.metrics.repl_terminal_lost_total(), 1, "the third is counted lost");
    panicked_once_and_nothing_left(&n);
}

/// A ghost whose end panics once it is written: its CDR stands, and the copy
/// the end made resident is released with its key.
#[tokio::test(start_paused = true)]
async fn a_ghost_whose_end_panics_behind_its_write_is_released() {
    let n = backup(true).await;
    let key = replica(&n, "poisoned", false).await;
    n.membership.remove("w0");
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(keys_released(&n), [key], "its key is released");
    assert_eq!(n.cdr.snapshot().len(), 1, "its one CDR");
    assert_eq!(n.metrics.repl_terminal_lost_total(), 0, "none is counted lost");
    panicked_once_and_nothing_left(&n);
}

/// A deferred terminal of a primary that lives, whose eviction panics: its
/// key is released and its CDR counted lost, as the eviction does.
#[tokio::test(start_paused = true)]
async fn a_deferred_terminal_whose_eviction_panics_is_released() {
    let n = backup(false).await;
    let keys = [replica(&n, "poisoned", true).await, replica(&n, "zlast", true).await];
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(keys_released(&n), sorted(keys), "both keys are released");
    assert_eq!(n.metrics.repl_terminal_lost_total(), 2, "both counted lost");
    assert!(n.cdr.snapshot().is_empty(), "their CDRs are their primary's");
    panicked_once_and_nothing_left(&n);
}

/// The ghost's end waits on a task of its own for the turn holding its call's
/// lock, and panics there.
#[tokio::test(start_paused = true)]
async fn a_ghost_whose_end_panics_behind_its_lock_s_holder_is_released() {
    let n = backup(false).await;
    let key = replica(&n, "poisoned", false).await;
    n.membership.remove("w0");
    let call_ref = answered("w0", "w1", "poisoned").call_ref;
    let held = n.core.router_ctx().state.lock(&call_ref).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(keys_released(&n).is_empty(), "the ghost waits for the lock");
    drop(held);
    sip_clock::testkit::settle().await;
    assert_eq!(keys_released(&n), [key], "its key is released");
    assert_eq!(n.metrics.repl_terminal_lost_total(), 1, "its CDR is counted lost");
    panicked_once_and_nothing_left(&n);
}
