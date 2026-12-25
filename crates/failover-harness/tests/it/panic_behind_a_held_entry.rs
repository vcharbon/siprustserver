//! **An entry that panics on a call's outbox holds none of the ones queued
//! behind it.** The replication to the backup is stalled, so alice's ACK and
//! the BYE right behind it wait on the outbox, each to its own cap (ADR-0055
//! §3), and the ACK panics as it leaves: the BYE leaves behind it, in its
//! turn, and the call ends released on both nodes.
//!
//! Beyond the failover sweep: a send that panics.

use std::time::Duration;

use failover_harness::cluster::{Cluster, ClusterRecipe};
use failover_harness::sweep::{ALICE, BOB};
use failover_harness::{assert_call_fully_released, total_cdrs_for};

use crate::call_terminate_on_backup::{ANSWER, OFFER};

/// The hold's default cap.
const CAP: Duration = Duration::from_millis(100);

#[tokio::test(start_paused = true)]
async fn the_entry_behind_a_panicked_one_leaves_in_its_turn() {
    let recipe = ClusterRecipe::routing_to(BOB.parse().unwrap());
    let mut cluster = Cluster::start("panic-behind-a-held-entry", &recipe).await;
    let alice = cluster.fh.agent("alice", ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    cluster.place_next_call(&alice, "b1");
    let mut call = alice.invite(&bob).with_sdp(OFFER).through(cluster.proxy.addr()).send().await;
    bob.receive("INVITE").await.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    cluster.fh.advance(Duration::from_millis(300)).await;
    let call_ref = cluster.node("b1").scan_primary("b1").pop().expect("b1 holds the call");

    cluster.fh.stall("b1", "b2");
    cluster.fh.expect_handler_panics();
    cluster.fh.turn_points().fail_next_send("b1");
    let mut dialog = call.ack().await;
    let hung_up = tokio::time::Instant::now();
    let mut bye = dialog.bye().await;
    bye.expect(200).await;
    assert!(hung_up.elapsed() >= CAP, "the BYE's turn waits for its own cap");
    bob.receive("BYE").await.respond(200, "OK").await;
    cluster.fh.resume("b1", "b2");

    let clear = cluster.fh.settle_terminal(async || cluster.is_clear_of(&call_ref).await).await;
    assert!(clear, "the cluster forgets the call, its limiter set too");
    assert_eq!(cluster.node("b1").metrics().handler_panics_total(), 1, "counted once");
    assert_eq!(total_cdrs_for(&cluster.nodes(), &call_ref), 1, "one CDR");
    assert_call_fully_released(&cluster.nodes(), &call_ref).await;
    cluster.fh.tear_down().await;
}
