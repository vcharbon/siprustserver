//! The R3 teardown every run ends with fails a run that leaves something of
//! a call behind: a call still up, a limiter set still held, or no teardown.

use std::collections::HashMap;
use std::time::Duration;

use call_limiter::wire::AdmitEntry;
use failover_harness::cluster::{Cluster, ClusterRecipe};
use failover_harness::sweep::{ALICE, BOB};

use crate::call_terminate_on_backup::{ANSWER, OFFER};

/// A call answered and confirmed through the proxy, left up.
#[tokio::test(start_paused = true)]
#[should_panic(expected = "R3: the run ended with a call on")]
async fn a_call_left_up_fails_the_teardown() {
    let recipe = ClusterRecipe::routing_to(BOB.parse().unwrap());
    let cluster = Cluster::start("r3-call-left-up", &recipe).await;
    let alice = cluster.fh.agent("alice", ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    cluster.place_next_call(&alice, "b1");
    let mut call = alice.invite(&bob).with_sdp(OFFER).through(cluster.proxy.addr()).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let _dialog = call.ack().await;
    bob.receive("ACK").await;
    cluster.fh.tear_down().await;
}

/// What the teardown reads: in a confirmed call the primary holds the call,
/// its timers and its INVITE transactions, the backup the call's copy; once
/// the call is over and the copy lifetime past, neither holds anything.
#[tokio::test(start_paused = true)]
async fn the_teardown_reads_the_call_its_copy_timers_and_transactions() {
    let recipe = ClusterRecipe::routing_to(BOB.parse().unwrap());
    let cluster = Cluster::start("r3-reads", &recipe).await;
    let alice = cluster.fh.agent("alice", ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    cluster.place_next_call(&alice, "b1");
    let mut call = alice.invite(&bob).with_sdp(OFFER).through(cluster.proxy.addr()).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    cluster.fh.advance(Duration::from_millis(300)).await;

    let held: HashMap<_, _> = cluster.fh.holdings().into_iter().collect();
    let primary = &held["b1#g1"];
    assert!(primary.holds_a_call(), "the primary holds the call: {primary:?}");
    assert!(primary.timers > 0, "the primary holds the call's timers: {primary:?}");
    assert!(primary.transactions > 0, "the primary holds its transactions: {primary:?}");
    let backup = &held["b2#g1"];
    assert!(backup.replicas > 0, "the backup holds the call's copy: {backup:?}");

    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    cluster.fh.tear_down().await;
    for (key, holdings) in cluster.fh.holdings() {
        assert!(holdings.is_empty(), "{key} holds nothing past the copy lifetime: {holdings:?}");
    }
}

/// A set the limiter still holds when the calls are over.
#[tokio::test(start_paused = true)]
#[should_panic(expected = "R3: the limiter holds 1 set(s) at the end")]
async fn a_set_the_limiter_still_holds_fails_the_teardown() {
    let recipe = ClusterRecipe::routing_to(BOB.parse().unwrap());
    let cluster = Cluster::start("r3-set-held", &recipe).await;
    let entry = AdmitEntry { id: "trunk-a".to_string(), limit: 10 };
    cluster.limiter.admit("a-call-gone-elsewhere", 1, &[entry], false);
    cluster.fh.tear_down().await;
}

/// A run whose workers ran and that ends without its teardown.
#[tokio::test(start_paused = true)]
#[should_panic(expected = "the run ended without its R3 teardown")]
async fn a_run_without_its_teardown_fails_as_its_harness_drops() {
    let recipe = ClusterRecipe::routing_to(BOB.parse().unwrap());
    let _cluster = Cluster::start("r3-no-teardown", &recipe).await;
}
