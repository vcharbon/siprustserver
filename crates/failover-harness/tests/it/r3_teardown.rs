//! The R3 teardown every run ends with fails a run that leaves something of
//! a call behind: a call still up, a limiter set still held or freed by its
//! lease while a copy that knows its call ended survived, or no teardown.

use std::collections::HashMap;
use std::time::Duration;

use call_limiter::wire::AdmitEntry;
use failover_harness::cluster::{Cluster, ClusterRecipe};
use failover_harness::sweep::{ALICE, BOB};
use failover_harness::OwnedLapses;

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

/// A set no call released, held past the limiter's lease.
async fn lapsed_set(name: &str) -> Cluster {
    let recipe = ClusterRecipe::routing_to(BOB.parse().unwrap());
    let cluster = Cluster::start(name, &recipe).await;
    let entry = AdmitEntry { id: "trunk-a".to_string(), limit: 10 };
    cluster.limiter.admit("a-call-never-released", 1, &[entry], false);
    let lease = call_limiter::LimiterConfig::default().lease_sec;
    cluster.fh.advance(Duration::from_secs(lease.unsigned_abs() + 1)).await;
    assert_eq!(cluster.limiter.stats().current_total, 0, "the lease freed the set");
    cluster
}

/// A set the lease freed, where a copy of its call survived to release it.
#[tokio::test(start_paused = true)]
#[should_panic(expected = "R3: the limiter's lease freed the set(s) of 1 call(s)")]
async fn a_set_freed_by_its_lease_fails_the_teardown() {
    let cluster = lapsed_set("r3-set-lapsed").await;
    cluster.fh.tear_down().await;
}

/// A set the lease freed, its call lost with no copy that knows it ended:
/// the lease is its only release.
#[tokio::test(start_paused = true)]
async fn a_set_freed_by_its_lease_passes_when_no_copy_knows_its_call_ended() {
    let cluster = lapsed_set("r3-set-lapsed-no-copy").await;
    cluster.fh.lost_a_call_no_copy_knows_ended();
    cluster.fh.tear_down().await;
}

/// A known defect's declared lapse: the teardown holds the run to its count,
/// so one lapse fewer, the defect's correction, fails it as a listed cell
/// that passes fails the sweep's ratchet.
const OWNED: OwnedLapses = OwnedLapses { calls: 1, owner: "the correction's decision" };

#[tokio::test(start_paused = true)]
async fn a_lapse_a_known_defect_owns_passes_the_teardown() {
    let cluster = lapsed_set("r3-set-lapsed-owned").await;
    cluster.fh.lapses_owned_by(OWNED);
    cluster.fh.tear_down().await;
}

#[tokio::test(start_paused = true)]
#[should_panic(expected = "the correction's decision leaves 1: fewer is its correction landed")]
async fn a_known_defect_that_no_longer_lapses_fails_the_teardown() {
    let recipe = ClusterRecipe::routing_to(BOB.parse().unwrap());
    let cluster = Cluster::start("r3-owned-no-lapse", &recipe).await;
    cluster.fh.lapses_owned_by(OWNED);
    cluster.fh.tear_down().await;
}

/// bob refuses a call and the final to alice panics as it leaves: the worker
/// sends it again and releases the call, so only the teardown shows the panic.
#[tokio::test(start_paused = true)]
#[should_panic(expected = "handler defect: a turn panicked on b1")]
async fn an_undeclared_panic_fails_the_teardown() {
    let recipe = ClusterRecipe::routing_to(BOB.parse().unwrap());
    let cluster = Cluster::start("r3-undeclared-panic", &recipe).await;
    let alice = cluster.fh.agent("alice", ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    cluster.place_next_call(&alice, "b1");
    let mut call = alice.invite(&bob).with_sdp(OFFER).through(cluster.proxy.addr()).send().await;
    let mut uas = bob.receive("INVITE").await;
    call.expect(100).await;
    cluster.fh.turn_points().fail_next_send("b1");
    uas.respond(486, "Busy Here").await;
    call.expect(486).await;
    cluster.fh.tear_down().await;
}

/// A run whose workers ran and that ends without its teardown.
#[tokio::test(start_paused = true)]
#[should_panic(expected = "the run ended without its R3 teardown")]
async fn a_run_without_its_teardown_fails_as_its_harness_drops() {
    let recipe = ClusterRecipe::routing_to(BOB.parse().unwrap());
    let _cluster = Cluster::start("r3-no-teardown", &recipe).await;
}
