//! **What the transaction layer holds for a turn leaves past a panic on its
//! release.** The replication to the backup is slowed, so the answers to a
//! CANCEL, and the ACK of a refusal, are held for the turn's outbox entry
//! (ADR-0055 §3), whose step that releases them panics: the layer sends them
//! itself, once, before their peer repeats (RFC 3261 §17.1.1.2, §17.1.2.2).
//!
//! Beyond the failover sweep: a step that panics.

use std::time::Duration;

use b2bua::turn_probe::EntryStep;
use failover_harness::cluster::{Cluster, ClusterRecipe};
use failover_harness::sweep::{ALICE, BOB};
use failover_harness::{assert_call_fully_released, total_cdrs_for};
use scenario_harness::{Agent, ClientInvite, ServerTxn};
use tokio::time::Instant;

use crate::call_terminate_on_backup::OFFER;

/// How long each way of the replication takes, under the hold's cap.
const LAG_MS: u64 = 20;

/// The least a peer waits before it repeats what nothing answered.
const T1: Duration = Duration::from_millis(500);

/// alice's call, rung at bob, lives on `b1`, whose next `step` panics.
struct Scene {
    cluster: Cluster,
    alice: Agent,
    bob: Agent,
    call: ClientInvite,
    uas: ServerTxn,
    call_ref: String,
}

async fn ringing(name: &str, step: EntryStep) -> Scene {
    let recipe = ClusterRecipe::routing_to(BOB.parse().unwrap());
    let mut cluster = Cluster::start(name, &recipe).await;
    cluster.fh.expect_handler_panics();
    let alice = cluster.fh.agent("alice", ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    cluster.place_next_call(&alice, "b1");
    let proxy = cluster.proxy.addr();
    let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    cluster.fh.advance(Duration::from_millis(300)).await;
    let call_ref = cluster.node("b1").scan_primary("b1").pop().expect("b1 holds the call");
    cluster.fh.delay("b1", "b2", LAG_MS);
    cluster.fh.delay("b2", "b1", LAG_MS);
    cluster.fh.turn_points().fail_next_step("b1", step);
    Scene { cluster, alice, bob, call, uas, call_ref }
}

/// The call is over on both nodes: one panic counted, one CDR, nothing held.
async fn ends(cluster: Cluster, parties: [Agent; 2], call_ref: &str) {
    let clear = cluster.fh.settle_terminal(async || cluster.is_clear_of(call_ref).await).await;
    assert!(clear, "the cluster forgets the call, its limiter set too");
    let [alice, bob] = parties;
    cluster.fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    assert_eq!(cluster.node("b1").metrics().handler_panics_total(), 1, "counted once");
    assert_eq!(total_cdrs_for(&cluster.nodes(), call_ref), 1, "one CDR");
    assert_call_fully_released(&cluster.nodes(), call_ref).await;
    cluster.fh.tear_down().await;
}

/// alice CANCELs: she has her 200 and her 487, and bob is CANCELled.
#[tokio::test(start_paused = true)]
async fn the_answers_held_for_a_cancel_leave_past_a_panic() {
    let s = ringing("panic-on-held-cancel-answers", EntryStep::Cancel).await;
    let Scene { cluster, alice, bob, mut call, mut uas, call_ref } = s;
    let cancelled = Instant::now();
    let mut cancel = call.cancel().await;
    cancel.expect(200).await;
    call.expect(487).await;
    assert!(cancelled.elapsed() < T1, "answered after {:?}", cancelled.elapsed());
    bob.receive("CANCEL").await.respond(200, "OK").await;
    uas.respond(487, "Request Terminated").await;
    ends(cluster, [alice, bob], &call_ref).await;
}

/// bob refuses: he has his ACK, and alice the final of the turn that ends the
/// call.
#[tokio::test(start_paused = true)]
async fn the_ack_held_for_a_refusal_leaves_past_a_panic() {
    let s = ringing("panic-on-a-held-ack", EntryStep::Ack).await;
    let Scene { cluster, alice, bob, mut call, mut uas, call_ref } = s;
    let refused = Instant::now();
    uas.respond(486, "Busy Here").await;
    uas.expect_ack().await;
    assert!(refused.elapsed() < T1, "ACKed after {:?}", refused.elapsed());
    call.expect(486).await;
    ends(cluster, [alice, bob], &call_ref).await;
}
