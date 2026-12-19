//! The readmission gate across a bulk reclaim's passes: while a pass runs it
//! holds the reclaim commands and releases nothing, whatever the node's own
//! endpoint reads, and an endpoint that stops reading ready during the arming
//! pass leaves the calls not armed yet parked, as it leaves them behind a
//! closed gate.

use std::time::Duration;

use sip_net_testkit::SimulatedSignalingNetwork;

use super::batch_tests::{
    release_all_and_nothing_left, send, stored_partition, until_armed, PARTITION,
};
use crate::router::reclaim::tests::{body, stamped};
use crate::router::test_support::{answered, node_on, put_body, Node};
use crate::router::ReplCommand;
use crate::store::{CallStore, CallTopology, Enveloped, PartitionRole, PutOpts};

/// The call of `calls` the park pass takes first, or last, in `callRef` order.
fn in_pass_order(calls: &[call::Call], last: bool) -> call::Call {
    let mut ordered: Vec<&call::Call> = calls.iter().collect();
    ordered.sort_by(|a, b| a.call_ref.cmp(&b.call_ref));
    let pick = if last { ordered.last() } else { ordered.first() };
    (*pick.expect("a call")).clone()
}

/// Let the node run until its own endpoint reads `ready`.
async fn until_endpoint_reads(n: &Node, ready: bool) {
    let ctx = n.core.router_ctx();
    let watch = ctx.readiness.own_endpoint_ready().expect("a membership watch");
    for _ in 0..1_000_000 {
        if *watch.borrow() == ready {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("the own endpoint never reads ready={ready}");
}

/// Let the node run until the count of its parked calls is `reached`.
async fn until_parked(n: &Node, reached: impl Fn(usize) -> bool) {
    let ctx = n.core.router_ctx();
    for _ in 0..1_000_000 {
        if reached(ctx.state.parked().len()) {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("the parked calls never reach the count awaited");
}

/// The backup refused the node's reverse flush of the partition's last call,
/// a call the backup wrote, and the refusal reaches the router right after
/// the park pass's first batch. The gate holds it while the pass runs: it
/// meets the call the pass made live and wrote, not a call absent here.
#[tokio::test(start_paused = true)]
async fn a_refused_flush_taken_mid_pass_meets_the_call_the_pass_makes_live() {
    let n = node_on(&SimulatedSignalingNetwork::new(1), "w0", |_| {}, Vec::new()).await;
    let ctx = n.core.router_ctx().clone();
    let last = in_pass_order(&stored_partition(&n).await, true);
    let call_ref = last.call_ref.clone();
    let wrote = Enveloped::new(last.clone(), Some(CallTopology::new("w0", "w1", 6, 1)));
    let (pri, keys, opts) =
        (PartitionRole::Primary, call::call_index_keys(&last), PutOpts::default());
    n.store
        .put_call(pri, "w0", &call_ref, body(&wrote), &keys, 600_000, 6, 1, &opts)
        .await
        .unwrap();
    let copy = Enveloped::new(last, Some(CallTopology::new("w0", "w1", 4, 2)));
    let copy = stamped(copy, 4, 1);

    send(&n, ReplCommand::ReclaimAll);
    let refused = ReplCommand::ReverseFlushRefused {
        call_ref: call_ref.clone(),
        body: body(&copy).into(),
        origin_now_ms: 0,
    };
    send(&n, refused);
    until_armed(&n, PARTITION).await;

    let met = ctx.state.topology(&call_ref).expect("the call is live and replicable");
    assert_eq!(met.vector(), (7, 2), "the pass's write, and the backup's copy met it");
    release_all_and_nothing_left(&n).await;
}

/// The own endpoint starts reading ready in the middle of a park pass, with a
/// straggler's reclaim held and the park of the pass's first call deferred, a
/// turn holding its lock. The gate releases nothing while the pass runs: the
/// whole partition is parked, then armed, and the straggler is reclaimed
/// behind the arming.
#[tokio::test(start_paused = true)]
async fn an_endpoint_reading_ready_mid_pass_releases_nothing_before_the_pass_ends() {
    let n = node_on(&SimulatedSignalingNetwork::new(1), "w0", |_| {}, Vec::new()).await;
    n.membership.set_conditions("w0", false, false);
    until_endpoint_reads(&n, false).await;
    let ctx = n.core.router_ctx().clone();
    let first = in_pass_order(&stored_partition(&n).await, false);
    let turn = ctx.state.lock(&first.call_ref).await;

    send(&n, ReplCommand::ReclaimAll);
    until_parked(&n, |parked| parked > 0).await;
    let straggler = answered("w0", "w1", "straggler");
    put_body(&n.store, PartitionRole::Primary, "w0", &straggler).await;
    send(&n, ReplCommand::ReclaimCall(straggler.call_ref.clone()));
    n.membership.set_conditions("w0", true, false);
    until_endpoint_reads(&n, true).await;
    assert!(
        ctx.state.parked().len() < PARTITION / 2,
        "the endpoint reads ready in the middle of the park pass"
    );

    drop(turn);
    until_armed(&n, PARTITION + 1).await;
    release_all_and_nothing_left(&n).await;
}

/// The own endpoint reads ready, the arming pass starts, then the endpoint
/// stops reading ready before the pass ends. The calls not armed yet stay
/// parked and the straggler's reclaim stays held while it does not read
/// ready; once it reads ready again, the rest is armed and the straggler
/// reclaimed.
#[tokio::test(start_paused = true)]
async fn an_endpoint_flapping_mid_arming_leaves_the_rest_parked_until_it_reads_ready() {
    let n = node_on(&SimulatedSignalingNetwork::new(1), "w0", |_| {}, Vec::new()).await;
    n.membership.set_conditions("w0", false, false);
    until_endpoint_reads(&n, false).await;
    let ctx = n.core.router_ctx().clone();
    stored_partition(&n).await;
    send(&n, ReplCommand::ReclaimAll);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(ctx.state.parked().len(), PARTITION, "the whole partition is parked, none armed");
    let straggler = answered("w0", "w1", "straggler");
    put_body(&n.store, PartitionRole::Primary, "w0", &straggler).await;
    send(&n, ReplCommand::ReclaimCall(straggler.call_ref.clone()));

    n.membership.set_conditions("w0", true, false);
    until_parked(&n, |parked| parked < PARTITION).await;
    n.membership.set_conditions("w0", false, false);
    until_endpoint_reads(&n, false).await;
    let at_flap = ctx.state.parked().len();
    assert!(at_flap > 0, "the endpoint stops reading ready before the arming pass ends");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(ctx.state.parked().len(), at_flap, "no call is armed while it does not read ready");
    assert!(ctx.state.peek(&straggler.call_ref).is_none(), "the straggler's reclaim is held");

    n.membership.set_conditions("w0", true, false);
    until_armed(&n, PARTITION + 1).await;
    release_all_and_nothing_left(&n).await;
}
