//! **A caller's 100 that panics on its call's outbox ends the setup.** The
//! replication to the backup is slowed, so the 100 waits behind the creation
//! write (ADR-0070, ADR-0055 §3) while the turn that queued it goes on: bob is
//! dialled. The 100 then panics as the drainer sends it, which strikes the
//! call (ADR-0020 X6): bob is CANCELled, alice is answered 503, and the call
//! ends released on both nodes.
//!
//! Beyond the failover sweep: a send that panics.

use std::time::Duration;

use failover_harness::cluster::{Cluster, ClusterRecipe};
use failover_harness::sweep::{ALICE, BOB};
use failover_harness::{assert_call_fully_released, total_cdrs_for};
use tokio::time::Instant;

use crate::call_terminate_on_backup::OFFER;

/// How long each way of the replication takes, under the hold's cap.
const LAG_MS: u64 = 20;

/// The most alice waits for her final once bob's INVITE ended.
const AT_ONCE: Duration = Duration::from_millis(500);

#[tokio::test(start_paused = true)]
async fn a_held_provisional_that_panics_ends_the_setup() {
    let recipe = ClusterRecipe::routing_to(BOB.parse().unwrap());
    let mut cluster = Cluster::start("panic-on-a-held-provisional", &recipe).await;
    cluster.fh.expect_handler_panics();
    let alice = cluster.fh.agent("alice", ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    cluster.place_next_call(&alice, "b1");
    cluster.fh.delay("b1", "b2", LAG_MS);
    cluster.fh.delay("b2", "b1", LAG_MS);
    cluster.fh.turn_points().fail_next_rider("b1");

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(cluster.proxy.addr()).send().await;
    let mut uas = bob.receive("INVITE").await;
    let call_ref = cluster.node("b1").scan_primary("b1").pop().expect("b1 holds the call");
    uas.respond(180, "Ringing").await;
    let mut cancel = bob.try_receive("CANCEL").await.expect("bob is CANCELled");
    cancel.respond(200, "OK").await;
    uas.respond(487, "Request Terminated").await;
    let ended = Instant::now();
    call.try_expect_final(503).await.expect("alice is answered 503");
    assert!(ended.elapsed() <= AT_ONCE, "answered after {:?}", ended.elapsed());

    let clear = cluster.fh.settle_terminal(async || cluster.is_clear_of(&call_ref).await).await;
    assert!(clear, "the cluster forgets the call, its limiter set too");
    cluster.fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    let m = cluster.node("b1").metrics();
    assert_eq!((m.handler_panics_total(), m.reaper_verdicts_total()), (1, 1), "one strike");
    assert_eq!(total_cdrs_for(&cluster.nodes(), &call_ref), 1, "one CDR");
    assert_call_fully_released(&cluster.nodes(), &call_ref).await;
    cluster.fh.tear_down().await;
}
