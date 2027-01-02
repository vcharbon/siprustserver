//! **A new call that reaches a worker as its process closes is dialled by
//! nobody and refused at once by the other worker.** A drained worker stops
//! its turns, then closes its replication, then its process ends: from the
//! instant it refuses a replication connect, an INVITE that reaches its SIP
//! socket, still open, starts nothing. The proxy reads it dead 300 ms later
//! and places the caller's Timer A copy at the other worker, whose connect is
//! refused.
//!
//! Beyond the failover sweep: the sweep's stopped worker holds the call.

use std::time::Duration;

use b2bua::drain::DrainBounds;
use b2bua::repl::SyncLevel;
use failover_harness::cluster::{Cluster, ClusterRecipe};
use failover_harness::sweep::{ALICE, BOB};
use failover_harness::{Incident, WorkerHealth};

use crate::call_terminate_on_backup::OFFER;
use crate::unwritten_invite_of_a_dead_primary::{
    assert_bare, finals_to, first_invite_reaching, responses_to, T1, TIMER_B,
};

/// A drain with no call to wait for.
const BOUNDS: DrainBounds = DrainBounds {
    grace: Duration::from_secs(1),
    accept: Duration::ZERO,
    floor: Duration::ZERO,
    release_flush: Duration::ZERO,
    cdr_flush: Duration::ZERO,
    head_read: Duration::ZERO,
};
/// The process lives this long once its drained close ran.
const CLOSING_MS: u64 = 5;
/// The few hops of 1 ms each a refusal takes from the living worker.
const HOPS_MS: u64 = 20;

/// The INVITE leaves the caller `ahead` ms from the start of the close, two
/// hops from the closing worker.
async fn reaches_a_closing_worker(ahead: u64) {
    let name = format!("new-call-to-a-stopping-worker-{ahead}");
    let recipe = ClusterRecipe::routing_to(BOB.parse().expect("bob's address"));
    let mut cluster = Cluster::start_at(&name, &recipe, SyncLevel::Applied).await;
    let alice = cluster.fh.agent("alice", ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    let placement = cluster.place_next_call(&alice, "b1");
    cluster.fh.strike(Incident::PrimaryStoppedAtOnce);
    let closing = cluster.node_mut("b1").begin_exit(BOUNDS);
    tokio::time::sleep(Duration::from_millis(ahead)).await;
    let invite = alice.invite(&bob).with_sdp(OFFER).through(cluster.proxy.addr());
    let mut call = invite.send().await;
    closing.await.expect("the exit ends whole");
    let closing_at = cluster.node("b1").sip_addr();
    cluster.node_mut("b1").exited();
    tokio::time::sleep(Duration::from_millis(300)).await;
    cluster.proxy.set_health(&placement.primary, WorkerHealth::Dead);
    tokio::time::sleep(T1 - Duration::from_millis(300)).await;
    call.retransmit().await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    assert!(first_invite_reaching(&cluster, closing_at).is_some(), "[{name}] it reached b1");
    let backup = cluster.node(&placement.backup).sip_addr();
    let copy_at = first_invite_reaching(&cluster, backup).expect("the copy reached the backup");
    let finals = finals_to(&cluster, &alice);
    assert!(
        finals.first().is_some_and(|(s, at)| *s == 503 && *at <= copy_at + HOPS_MS),
        "[{name}] refused at once, the copy received at {copy_at}: {finals:?}"
    );
    assert_bare(&call.expect(503).await);
    cluster.fh.linger_peers(&[&alice, &bob], TIMER_B).await;
    let responses = responses_to(&cluster, &alice);
    assert!(responses.iter().all(|(s, _)| *s == 503), "[{name}] the 503 alone: {responses:?}");
    assert!(first_invite_reaching(&cluster, bob.addr()).is_none(), "[{name}] nobody is dialled");
    cluster.fh.assert_sip_rfc_clean(&name);
    cluster.fh.tear_down().await;
}

#[tokio::test(start_paused = true)]
async fn a_new_call_reaching_a_closing_worker_is_refused_at_once_by_the_other() {
    for ahead in 0..CLOSING_MS {
        reaches_a_closing_worker(ahead).await;
    }
}
