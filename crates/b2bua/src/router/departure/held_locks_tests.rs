//! A departure sweep over a partition in which one call's lock is held: the
//! calls behind it are taken over and discharged at once, and it is served
//! when its lock is free.

use std::time::Duration;

use sip_net::{BindUdpOpts, SignalingNetwork};
use sip_net_testkit::SimulatedSignalingNetwork;

use super::tests::{born, ended, heard, put, tryings_alone, BAK};
use super::{take_over_departed, take_over_read_dead};
use crate::router::test_support::{node_on, src};
use crate::store::CallStore;

const AT_ONCE: Duration = Duration::from_millis(200);

/// The first call's turn holds its lock: the next call of the departed peer is
/// taken over all the same, and the first one once its turn is over.
#[tokio::test(start_paused = true)]
async fn a_call_whose_lock_is_held_delays_no_other_takeover_of_a_departed_peer() {
    let net = SimulatedSignalingNetwork::new(1);
    let n = node_on(&net, "w1", |_| {}, Vec::new()).await;
    let caller = net.bind_udp(BindUdpOpts::new(src(), 64)).await.unwrap();
    let ctx = n.core.router_ctx();
    let (held, next) = (born("a-held"), born("b-next"));
    put(&n.store, &held).await;
    put(&n.store, &next).await;
    let turn = ctx.state.lock(&held.call_ref).await;

    take_over_departed(ctx, "w0");

    let lines = heard(caller.as_ref(), AT_ONCE).await;
    assert!(ctx.state.contains(&next.call_ref), "the next call is taken over at once: {lines:?}");
    assert!(tryings_alone(&lines, 1), "its caller hears its 100: {lines:?}");
    assert!(!ctx.state.contains(&held.call_ref), "the held call waits for its turn");
    drop(turn);
    let lines = heard(caller.as_ref(), AT_ONCE).await;
    assert!(tryings_alone(&lines, 1), "the held call's caller hears its 100: {lines:?}");
    assert!(ctx.state.contains(&held.call_ref), "the held call is taken over after its turn");
    assert_eq!(n.metrics.repl_takeover_hydrated_total(), 2, "each call taken over once");
}

/// The same on a dead verdict.
#[tokio::test(start_paused = true)]
async fn a_call_whose_lock_is_held_delays_no_other_takeover_of_a_peer_read_dead() {
    let net = SimulatedSignalingNetwork::new(1);
    let n = node_on(&net, "w1", |_| {}, Vec::new()).await;
    let caller = net.bind_udp(BindUdpOpts::new(src(), 64)).await.unwrap();
    let ctx = n.core.router_ctx();
    let (held, next) = (born("a-held"), born("b-next"));
    put(&n.store, &held).await;
    put(&n.store, &next).await;
    let turn = ctx.state.lock(&held.call_ref).await;

    assert!(take_over_read_dead(ctx, "w0", None), "this node backs calls of w0");

    let lines = heard(caller.as_ref(), AT_ONCE).await;
    assert!(ctx.state.contains(&next.call_ref), "the next call is taken over at once: {lines:?}");
    drop(turn);
    heard(caller.as_ref(), AT_ONCE).await;
    assert!(ctx.state.contains(&held.call_ref), "the held call is taken over after its turn");
}

/// An ended call whose lock is held delays the discharge of no other; its own
/// follows its turn, each call leaving one CDR and no lock entry.
#[tokio::test(start_paused = true)]
async fn an_ended_call_whose_lock_is_held_delays_no_other_discharge() {
    let net = SimulatedSignalingNetwork::new(1);
    let n = node_on(&net, "w1", |_| {}, Vec::new()).await;
    let ctx = n.core.router_ctx();
    let (held, next) = (ended("a-held"), ended("b-next"));
    put(&n.store, &held).await;
    put(&n.store, &next).await;
    let discharged =
        || -> Vec<String> { n.cdr.snapshot().into_iter().map(|r| r.call_ref).collect() };
    let turn = ctx.state.lock(&held.call_ref).await;

    take_over_departed(ctx, "w0");
    tokio::time::sleep(AT_ONCE).await;

    assert_eq!(
        discharged(),
        std::slice::from_ref(&next.call_ref),
        "the next call is discharged at once"
    );
    drop(turn);
    tokio::time::sleep(AT_ONCE).await;
    assert_eq!(discharged(), [next.call_ref.clone(), held.call_ref.clone()], "one CDR each");
    for call in [&held, &next] {
        assert!(n.store.get_call(BAK, "w0", &call.call_ref).await.unwrap().is_none());
    }
    assert_eq!(ctx.state.lock_count(), 0, "no lock entry is left behind");
}
