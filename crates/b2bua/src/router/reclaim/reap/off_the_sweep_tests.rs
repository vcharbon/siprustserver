//! The bodies a replica reap ends wait on their own writes and locks off the
//! sweep, which goes on: the reaper aborts a hung turn in time. Each body is
//! judged again under its call's lock, so one whose primary came back while
//! it waited is left to that primary, and a live call whose expired body a pass
//! took goes on: its lock is let go at once. A probe's hold of each ending at
//! its write stands for its outbox's wait.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use b2bua_sdk::event::CallEvent;
use call::{Call, CallModelState};
use sip_net_testkit::SimulatedSignalingNetwork;

use crate::decision::ScriptedDecisionEngine;
use crate::router::test_support::{answered, node_probed, node_with, Node};
use crate::store::{CallStore, CallTopology, PartitionRole, PutOpts};
use crate::turn_probe::{Hold, TurnMark, TurnPoint, TurnProbe, TurnProbes};

/// The expired ghosts of one pass, each ending held [`ENDING`].
const GHOSTS: usize = 40;
const ENDING: Duration = Duration::from_secs(1);

/// Holds every ghost's ending at its write, and the first turn of the call
/// `hung` for ever.
#[derive(Default)]
struct Waits {
    hung: AtomicBool,
    held: Arc<AtomicUsize>,
    widest: AtomicUsize,
}

impl TurnProbe for Waits {
    fn reached(&self, mark: &TurnMark<'_>) -> Option<Hold> {
        if mark.point != TurnPoint::Logged {
            return None;
        }
        if mark.call_ref.contains("hung") {
            let first = !self.hung.swap(true, Ordering::SeqCst);
            return first.then(|| Box::pin(std::future::pending()) as Hold);
        }
        let held = self.held.clone();
        self.widest.fetch_max(held.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
        Some(Box::pin(async move {
            tokio::time::sleep(ENDING).await;
            held.fetch_sub(1, Ordering::SeqCst);
        }))
    }
}

/// `call` of `w0` in the backup partition of `n`, its body expiring a second
/// on.
async fn expiring(n: &Node, call: &Call) {
    let body = crate::store::envelope::placed_body(call).unwrap();
    let (keys, opts) = (call::call_index_keys(call), PutOpts::default());
    let (bak, r) = (PartitionRole::Backup, &call.call_ref);
    n.store.put_call(bak, "w0", r, body, &keys, 1_000, 1, 0, &opts).await.unwrap();
}

async fn joined(n: &Node) {
    n.membership.add(topology::Peer::new("w0", "w0"));
    tokio::time::sleep(Duration::from_millis(500)).await;
}

/// A turn of a live call hangs as a pass takes the ghosts: the reaper aborts
/// it on time, and every ghost ends once, a bounded number at a time.
#[tokio::test(start_paused = true)]
async fn the_ends_of_a_pass_hold_no_abort_of_a_hung_turn() {
    let net = SimulatedSignalingNetwork::new(1);
    let decision = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.2", 9));
    let tune = |c: &mut crate::config::B2buaConfig| c.reaper_sweep_interval_sec = 1;
    let waits = Arc::new(Waits::default());
    let probes = TurnProbes::new(waits.clone());
    let n = node_probed(&net, "w1", decision, tune, Vec::new(), probes).await;
    let ctx = n.core.router_ctx();
    joined(&n).await;
    let hung = answered("w1", "w2", "hung");
    ctx.state.create(hung.clone(), Some(CallTopology::new("w1", "w2", 1, 0)));
    let event = CallEvent::InternalEvent {
        call_ref: hung.call_ref.clone(),
        topic: "held-turn".into(),
        outcome: String::new(),
        payload: serde_json::Value::Null,
        body: Vec::new(),
        incarnation: None,
    };
    ctx.reentry_tx.send(event).unwrap();
    for nth in 0..GHOSTS {
        expiring(&n, &answered("w0", "w1", &format!("ghost{nth}"))).await;
    }
    n.membership.remove("w0");
    tokio::time::sleep(Duration::from_millis(1_600)).await;
    assert!(waits.held.load(Ordering::SeqCst) > 0, "a pass took the ghosts");
    assert!(waits.hung.load(Ordering::SeqCst), "the live call's turn hangs");

    ctx.reaper.on_overflow_ceiling(&hung.call_ref);
    tokio::time::sleep(Duration::from_secs(5)).await;
    let state = ctx.state.model_state(&hung.call_ref);
    assert_ne!(state, Some(CallModelState::Active), "the hung turn is aborted, its call ends");

    tokio::time::sleep(Duration::from_secs(60)).await;
    let mut ended: Vec<_> = n.cdr.snapshot().into_iter().map(|c| c.call_ref).collect();
    ended.retain(|r| r.contains("ghost"));
    ended.sort();
    assert_eq!(ended.len(), GHOSTS, "every ghost ends");
    ended.dedup();
    assert_eq!(ended.len(), GHOSTS, "once");
    let widest = waits.widest.load(Ordering::SeqCst);
    assert!((2..GHOSTS).contains(&widest), "{widest} endings at a time");
    assert_eq!(ctx.state.active_count(), 0, "no copy is left");
    assert_eq!(ctx.state.lock_count(), 0, "no lock entry is left behind");
}

/// `call` expired while a turn held its lock, its primary back in the
/// membership before that turn let it go.
async fn returned_primary(call: &Call) -> Node {
    let n = node_with("w1", |c| c.reaper_sweep_interval_sec = 1).await;
    n.core.router_ctx().limiter.hold_releases();
    joined(&n).await;
    let held = n.core.router_ctx().state.lock(&call.call_ref).await;
    expiring(&n, call).await;
    n.membership.remove("w0");
    tokio::time::sleep(Duration::from_secs(3)).await;
    let stored = n.store.peek_body_raw(PartitionRole::Backup, "w0", &call.call_ref).await;
    assert!(stored.is_none(), "a pass took the body");
    joined(&n).await;
    drop(held);
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(n.cdr.snapshot().is_empty(), "no CDR: its primary may serve the call");
    let state = &n.core.router_ctx().state;
    assert_eq!((state.active_count(), state.lock_count()), (0, 0), "nothing is left");
    n
}

#[tokio::test(start_paused = true)]
async fn a_ghost_whose_primary_came_back_is_left_alone() {
    let mut ghost = answered("w0", "w1", "ghost");
    ghost.limiter.owe_release();
    let n = returned_primary(&ghost).await;
    assert!(n.core.router_ctx().limiter.waiting_keys().is_empty(), "its key is its primary's");
    assert_eq!(n.metrics.repl_terminal_lost_total(), 0, "no ended call is lost");
}

/// A deferred terminal is evicted, as one whose primary never left.
#[tokio::test(start_paused = true)]
async fn a_deferred_terminal_whose_primary_came_back_is_evicted() {
    let mut ended = answered("w0", "w1", "deferred");
    ended.limiter.owe_release();
    call::testkit::stage_leg(&mut ended.a_leg, call::LegState::Terminated);
    ended.state = CallModelState::Terminated;
    let n = returned_primary(&ended).await;
    let released = n.core.router_ctx().limiter.waiting_keys();
    assert_eq!(released, [ended.limiter.key().to_string()], "its key is released");
    assert_eq!(n.metrics.repl_terminal_lost_total(), 1, "its CDR is its primary's");
}

/// Live copies whose expired bodies a pass took while a turn held their
/// locks: the next turn of each gets its lock as that turn lets it go, however
/// many endings of others run.
#[tokio::test(start_paused = true)]
async fn a_live_call_waits_for_no_ending_of_another() {
    let net = SimulatedSignalingNetwork::new(1);
    let decision = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.2", 9));
    let tune = |c: &mut crate::config::B2buaConfig| c.reaper_sweep_interval_sec = 1;
    let waits = Arc::new(Waits::default());
    let probes = TurnProbes::new(waits.clone());
    let n = node_probed(&net, "w1", decision, tune, Vec::new(), probes).await;
    let ctx = n.core.router_ctx();
    joined(&n).await;
    let mut turns = Vec::new();
    for nth in 0..GHOSTS {
        let live = answered("w0", "w1", &format!("live{nth}"));
        expiring(&n, &live).await;
        let guard = ctx.state.lock(&live.call_ref).await;
        ctx.state.create(live.clone(), Some(CallTopology::new("w0", "w1", 1, 1)));
        turns.push((live.call_ref, guard));
        expiring(&n, &answered("w0", "w1", &format!("ghost{nth}"))).await;
    }
    n.membership.remove("w0");
    while waits.held.load(Ordering::SeqCst) == 0 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let refs: Vec<String> = turns.into_iter().map(|(call_ref, _turn)| call_ref).collect();
    let mut late = 0;
    for call_ref in &refs {
        let next = tokio::time::timeout(Duration::from_millis(1), ctx.state.lock(call_ref)).await;
        late += usize::from(next.is_err());
    }
    assert_eq!(late, 0, "live calls whose next turn waits for an ending");
    assert!(waits.held.load(Ordering::SeqCst) > 0, "endings run meanwhile");
    assert!(refs.iter().all(|r| ctx.state.contains(r)), "the live calls go on");
}

/// The bodies that wait for a slot hold no lock: a turn of each gets its own at once. While
/// more turns than there are slots keep theirs, each body ends as its own turn lets go: none of
/// the others holds a slot.
#[tokio::test(start_paused = true)]
async fn an_ending_that_waits_for_a_slot_holds_no_lock_and_no_slot_waits_for_one() {
    const BODIES: usize = 100;
    let net = SimulatedSignalingNetwork::new(1);
    let decision = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.2", 9));
    let tune = |c: &mut crate::config::B2buaConfig| c.reaper_sweep_interval_sec = 1;
    let waits = Arc::new(Waits::default());
    let probes = TurnProbes::new(waits.clone());
    let n = node_probed(&net, "w1", decision, tune, Vec::new(), probes).await;
    let ctx = n.core.router_ctx();
    joined(&n).await;
    let ghosts: Vec<Call> =
        (0..BODIES).map(|nth| answered("w0", "w1", &format!("ghost{nth}"))).collect();
    for ghost in &ghosts {
        expiring(&n, ghost).await;
    }
    n.membership.remove("w0");
    while waits.held.load(Ordering::SeqCst) == 0 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let ending = waits.held.load(Ordering::SeqCst);
    let mut turns = Vec::new();
    for ghost in &ghosts {
        let turn = ctx.state.lock(&ghost.call_ref);
        turns.extend(tokio::time::timeout(Duration::from_millis(1), turn).await.ok());
    }
    assert_eq!(turns.len(), BODIES - ending, "each body that waits for a slot lets its lock go");

    tokio::time::sleep(2 * ENDING).await;
    let all = turns.split_off(10);
    for (nth, turn) in turns.into_iter().enumerate() {
        assert_eq!(n.cdr.snapshot().len(), ending + nth, "those whose turn let go, and no other");
        drop(turn);
        tokio::time::sleep(ENDING + Duration::from_millis(100)).await;
    }

    drop(all);
    tokio::time::sleep(Duration::from_secs(10)).await;
    let mut ended: Vec<_> = n.cdr.snapshot().into_iter().map(|c| c.call_ref).collect();
    ended.sort();
    ended.dedup();
    assert_eq!((n.cdr.snapshot().len(), ended.len()), (BODIES, BODIES), "every ghost ends once");
    assert_eq!(ctx.state.lock_count(), 0, "no lock entry is left behind");
}
