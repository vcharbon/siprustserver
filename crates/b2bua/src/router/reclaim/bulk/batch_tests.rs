//! The bulk reclaim of a large partition runs in bounded batches, each its own
//! turn of the router loop: no single task poll parks, and no turn arms, more
//! than a slice of the partition, and work the loop takes between two batches
//! is served at once.
//! A request reaching a call whose batch has not run yet is served on the
//! call reclaimed on demand, and the whole partition still ends parked, then
//! armed.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use sip_net::{BindUdpOpts, SignalingNetwork};
use sip_net_testkit::SimulatedSignalingNetwork;
use tokio::sync::watch;

use crate::decision::ScriptedDecisionEngine;
use crate::router::test_support::{
    answered, caller_bye, heard, node_on, node_probed, put_body, src, Node, NODE_SIP_ADDR,
};
use crate::router::{ReplCommand, RouterCtx};
use crate::store::PartitionRole;
use crate::turn_probe::{Hold, TurnMark, TurnProbe, TurnProbes};

/// The calls of the partition the restarted node reclaims.
pub(super) const PARTITION: usize = 1024;

pub(super) fn send(n: &Node, cmd: ReplCommand) {
    n.core.fail_back_sender().expect("a wired node").send(cmd).unwrap();
}

/// Store `PARTITION` answered calls of `w0`'s own in its `pri:` partition, not
/// live: what a reboot reclaims.
pub(super) async fn stored_partition(n: &Node) -> Vec<call::Call> {
    let mut calls = Vec::with_capacity(PARTITION);
    for i in 0..PARTITION {
        let call = answered("w0", "w1", &format!("bulk-{i}"));
        put_body(&n.store, PartitionRole::Primary, "w0", &call).await;
        calls.push(call);
    }
    calls
}

/// Whether `live` calls are live here and none is parked.
fn all_armed(n: &Node, live: usize) -> bool {
    let state = &n.core.router_ctx().state;
    state.active_count() == live && state.parked().is_empty()
}

/// Let the node run until `live` calls are live here and armed.
pub(super) async fn until_armed(n: &Node, live: usize) {
    for _ in 0..10_000 {
        if all_armed(n, live) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    panic!("{live} calls are never live and armed");
}

/// The operator releases every call; nothing of the reclaim is left.
pub(super) async fn release_all_and_nothing_left(n: &Node) {
    n.core.release_all();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let ctx = n.core.router_ctx();
    assert_eq!(ctx.state.active_count(), 0, "no call is left");
    assert_eq!(ctx.state.lock_count(), 0, "no lock entry is left behind");
    assert_eq!(n.metrics.timer_live(), 0, "no timer is left behind");
}

/// The most calls one task poll made live, read by the runtime's poll hooks:
/// the stuck-poll watchdog's reading of a poll, in calls parked instead of
/// CPU time.
#[derive(Clone, Default)]
struct WidestPoll {
    ctx: Arc<OnceLock<Arc<RouterCtx>>>,
    at_entry: Arc<AtomicUsize>,
    widest: Arc<AtomicUsize>,
}

impl WidestPoll {
    fn live(&self) -> usize {
        self.ctx.get().map_or(0, |ctx| ctx.state.active_count())
    }

    fn runtime(&self) -> tokio::runtime::Runtime {
        let (before, after) = (self.clone(), self.clone());
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .on_before_task_poll(move |_| before.at_entry.store(before.live(), Ordering::SeqCst))
            .on_after_task_poll(move |_| {
                let made = after.live().saturating_sub(after.at_entry.load(Ordering::SeqCst));
                after.widest.fetch_max(made, Ordering::SeqCst);
            })
            .build()
            .expect("the runtime builds")
    }
}

#[test]
fn a_large_partition_is_parked_a_bounded_batch_per_poll() {
    let widest = WidestPoll::default();
    widest.runtime().block_on(async {
        let n = node_on(&SimulatedSignalingNetwork::new(1), "w0", |_| {}, Vec::new()).await;
        stored_partition(&n).await;
        let _ = widest.ctx.set(n.core.router_ctx().clone());

        send(&n, ReplCommand::ReclaimAll);
        until_armed(&n, PARTITION).await;
        let most = widest.widest.load(Ordering::SeqCst);
        assert!(
            most <= PARTITION / 4,
            "one poll parked {most} of {PARTITION} calls: the pass must yield between batches"
        );
        release_all_and_nothing_left(&n).await;
    });
}

/// The most parked calls one router turn armed: read as each turn starts, and
/// once more as the test reads it, so the last turn counts too.
#[derive(Default)]
struct WidestArmingTurn {
    ctx: OnceLock<Arc<RouterCtx>>,
    parked_at_last_turn: AtomicUsize,
    widest: AtomicUsize,
}

impl WidestArmingTurn {
    fn note(&self) {
        let parked = self.ctx.get().map_or(0, |ctx| ctx.state.parked().len());
        let before = self.parked_at_last_turn.swap(parked, Ordering::SeqCst);
        self.widest.fetch_max(before.saturating_sub(parked), Ordering::SeqCst);
    }

    fn widest(&self) -> usize {
        self.note();
        self.widest.load(Ordering::SeqCst)
    }
}

impl TurnProbe for WidestArmingTurn {
    fn reached(&self, _mark: &TurnMark<'_>) -> Option<Hold> {
        None
    }

    fn router_turn(&self, _node: &str) -> Option<Hold> {
        self.note();
        None
    }
}

/// The arming pass arms the parked partition a bounded batch per turn of the
/// router loop, so work the loop takes waits for one batch at most.
#[tokio::test(start_paused = true)]
async fn a_large_partition_is_armed_a_bounded_batch_per_router_turn() {
    let widest = Arc::new(WidestArmingTurn::default());
    let net = SimulatedSignalingNetwork::new(1);
    let decision = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.2", 9));
    let probes = TurnProbes::new(widest.clone());
    let n = node_probed(&net, "w0", decision, |_| {}, Vec::new(), probes).await;
    stored_partition(&n).await;
    let _ = widest.ctx.set(n.core.router_ctx().clone());

    send(&n, ReplCommand::ReclaimAll);
    until_armed(&n, PARTITION).await;
    let most = widest.widest();
    assert!(
        most <= PARTITION / 4,
        "one router turn armed {most} of {PARTITION} calls: the pass must arm in batches"
    );
    release_all_and_nothing_left(&n).await;
}

/// Holds the router loop's next turn once armed, until the test lets it go.
struct HoldTurn {
    armed: AtomicBool,
    go: watch::Receiver<bool>,
}

impl TurnProbe for HoldTurn {
    fn reached(&self, _mark: &TurnMark<'_>) -> Option<Hold> {
        None
    }

    fn router_turn(&self, _node: &str) -> Option<Hold> {
        if !self.armed.swap(false, Ordering::SeqCst) {
            return None;
        }
        let mut go = self.go.clone();
        Some(Box::pin(async move {
            let _ = go.wait_for(|go| *go).await;
        }))
    }
}

/// The caller's BYE of `call` ([`caller_bye`]) sent to our Contact: its
/// Request-URI names the call.
fn caller_bye_to_our_contact(call: &call::Call) -> Vec<u8> {
    let bye = String::from_utf8(caller_bye(call)).expect("a UTF-8 BYE");
    let call_ref = crate::stack_identity::encode_param(&call.call_ref);
    let contact = format!("sip:b2bua@127.0.0.2:5080;callRef={call_ref}");
    bye.replacen("sip:b2bua@127.0.0.2:5080", &contact, 1).into_bytes()
}

/// The caller of the partition's last call in `callRef` order hangs up as
/// the reclaim starts: her BYE, sent to our Contact, reaches the router behind
/// the reclaim command. The call is reclaimed on demand, the BYE answered and
/// the call ended while the rest of the partition still waits for its
/// batches; the rest is then parked and armed whole.
#[tokio::test(start_paused = true)]
async fn a_request_to_a_call_not_parked_yet_is_served_between_batches() {
    let (go, held) = watch::channel(false);
    let hold = Arc::new(HoldTurn { armed: AtomicBool::new(false), go: held });
    let net = SimulatedSignalingNetwork::new(1);
    let decision = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.2", 9));
    let probes = TurnProbes::new(hold.clone());
    let n = node_probed(&net, "w0", decision, |_| {}, Vec::new(), probes).await;
    let caller = net.bind_udp(BindUdpOpts::new(src(), 64)).await.unwrap();
    let calls = stored_partition(&n).await;
    let last = calls.iter().max_by(|a, b| a.call_ref.cmp(&b.call_ref)).expect("a call");
    let ctx = n.core.router_ctx();

    hold.armed.store(true, Ordering::SeqCst);
    send(&n, ReplCommand::ReclaimAll);
    sip_clock::testkit::settle().await;
    let bye = caller_bye_to_our_contact(last);
    caller.send_to(&bye, SocketAddr::from(NODE_SIP_ADDR)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(5)).await;
    assert_eq!(ctx.state.active_count(), 0, "the router is held on the reclaim command");

    go.send(true).unwrap();
    let mut live_at_end = None;
    for _ in 0..1_000_000 {
        if n.cdr.snapshot().iter().any(|cdr| cdr.call_ref == last.call_ref) {
            live_at_end = Some(ctx.state.active_count());
            break;
        }
        tokio::task::yield_now().await;
    }
    let live = live_at_end.expect("the BYE ends its call");
    assert!(
        live < PARTITION - 1,
        "the BYE is served before the rest of the partition is parked: {live} calls live"
    );

    until_armed(&n, PARTITION - 1).await;
    let lines = heard(caller.as_ref(), Duration::from_millis(100)).await;
    assert_eq!(lines, ["SIP/2.0 200 OK"], "the BYE is answered once");
    let cdrs = n.cdr.snapshot().into_iter().filter(|c| c.call_ref == last.call_ref).count();
    assert_eq!(cdrs, 1, "the call's one CDR");
    release_all_and_nothing_left(&n).await;
}
