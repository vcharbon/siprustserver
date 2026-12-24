//! **A rejection held on its call's outbox while a later turn ends the call
//! still reaches the caller past a panic.** The replication to the backup is
//! stalled, so the 408 of the setup deadline waits for its cap (ADR-0055 §3).
//! bob refuses meanwhile, which ends the call; the 408 then panics as it
//! leaves. The call takes no more verdict, and alice is sent her 408 all the
//! same (ADR-0020 X6).
//!
//! Beyond the failover sweep: a send that panics.

use std::sync::Arc;
use std::time::Duration;

use failover_harness::cluster::{Cluster, ClusterRecipe};
use failover_harness::sweep::{ALICE, BOB};
use failover_harness::{assert_call_fully_released, total_cdrs_for};
use tokio::time::Instant;

use crate::call_terminate_on_backup::OFFER;

/// The hold's default cap.
const CAP: Duration = Duration::from_millis(100);

/// The setup deadline of the workers.
const SETUP: Duration = Duration::from_secs(5);

#[tokio::test(start_paused = true)]
async fn a_held_rejection_that_panics_past_the_end_of_its_call_reaches_the_caller() {
    let mut recipe = ClusterRecipe::routing_to(BOB.parse().unwrap());
    recipe.tune = Arc::new(|c| c.setup_timeout_ms = SETUP.as_millis() as i64);
    let mut cluster = Cluster::start("panic-on-a-held-rejection", &recipe).await;
    let alice = cluster.fh.agent("alice", ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    cluster.place_next_call(&alice, "b1");
    let sent = Instant::now();
    let mut call = alice.invite(&bob).with_sdp(OFFER).through(cluster.proxy.addr()).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    cluster.fh.advance(Duration::from_secs(4)).await;
    let call_ref = cluster.node("b1").scan_primary("b1").pop().expect("b1 holds the call");

    cluster.fh.stall("b1", "b2");
    cluster.fh.expect_handler_panics();
    cluster.fh.turn_points().fail_next_send("b1");
    let past_the_deadline = SETUP + CAP / 4;
    cluster.fh.advance(past_the_deadline - sent.elapsed()).await;
    uas.respond(486, "Busy Here").await;
    let (_, _) = call.try_expect_final(408).await.expect("alice is answered 408");
    assert!(sent.elapsed() >= SETUP + CAP, "the 408 waited for its cap");
    assert!(sent.elapsed() <= SETUP + 2 * CAP, "and left at it: {:?}", sent.elapsed());
    cluster.fh.resume("b1", "b2");

    let clear = cluster.fh.settle_terminal(async || cluster.is_clear_of(&call_ref).await).await;
    assert!(clear, "the cluster forgets the call, its limiter set too");
    let m = cluster.node("b1").metrics();
    assert_eq!((m.handler_panics_total(), m.reaper_verdicts_total()), (1, 0), "no verdict");
    assert_eq!(total_cdrs_for(&cluster.nodes(), &call_ref), 1, "one CDR");
    assert_call_fully_released(&cluster.nodes(), &call_ref).await;
    cluster.fh.tear_down().await;
}
