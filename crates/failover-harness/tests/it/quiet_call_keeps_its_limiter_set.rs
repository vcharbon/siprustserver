//! **A quiet call keeps its limiter set counted while its primary is dead.**
//! The primary dies once the call is established and its write applied at the
//! backup; the call then stays quiet for longer than the limiter's lease
//! (120 s). The survivor holds the call, resident or not, so the limiter counts
//! it until the caller's BYE, whose end releases the set: no set lapses and
//! none is re-created.
//!
//! Axes: the cluster's default sync level; the primary killed (it leaves the
//! survivor's membership) 500 ms after the caller's ACK; either no copy is ever
//! made before the BYE, or the caller's INFO [`KILL_TO_INFO`] after the kill
//! makes one that is shed once its transactions cleared; the set read
//! [`READ_AT`] after the kill, over one lease past any refresh the call's own
//! turns sent; the BYE [`BYE_AT`] after the kill, inside the replica TTL and
//! the B2BUA's keepalive interval.
//!
//! ```text
//!   alice ─INVITE/200/ACK─ b1 ─ bob; b1 killed
//!   (60 s: alice ─INFO─▶ b2 ─INFO─▶ bob; the copy is shed)
//!   210 s: the set is counted          240 s: alice ─BYE─▶ b2: released
//! ```
//!
//! Beyond the failover sweep: the limiter's count across a quiet call whose
//! primary is dead.

use std::time::Duration;

use failover_harness::assert_call_fully_over;
use failover_harness::cluster::{Cluster, ClusterRecipe, TRUNK};
use failover_harness::sweep::{ALICE, BOB};
use sip_message::generators::InDialogMethod;
use tokio::time::Instant;

use crate::call_terminate_on_backup::{ANSWER, OFFER};

/// When the caller's INFO leaves, after the kill.
const KILL_TO_INFO: Duration = Duration::from_secs(60);
/// When the limiter's count is read, after the kill: past one lease from the
/// INFO turn's refresh.
const READ_AT: Duration = Duration::from_secs(210);
/// When the caller's BYE leaves, after the kill.
const BYE_AT: Duration = Duration::from_secs(240);

#[tokio::test(start_paused = true)]
async fn a_quiet_call_never_taken_over_stays_counted_until_its_bye() {
    quiet_call_after_the_kill("limiter-set-of-a-call-never-taken-over", false).await;
}

#[tokio::test(start_paused = true)]
async fn a_call_whose_takeover_copy_was_shed_stays_counted_until_its_bye() {
    quiet_call_after_the_kill("limiter-set-of-a-shed-copy", true).await;
}

/// Advance the cluster until `since + after`.
async fn advance_until(cluster: &Cluster, since: Instant, after: Duration) {
    let left = (since + after).saturating_duration_since(Instant::now());
    cluster.fh.advance(left).await;
}

async fn quiet_call_after_the_kill(name: &str, info: bool) {
    let recipe = ClusterRecipe::routing_to(BOB.parse().unwrap());
    let mut cluster = Cluster::start(name, &recipe).await;
    let alice = cluster.fh.agent("alice", ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    let placement = cluster.place_next_call(&alice, "b1");

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(cluster.proxy.addr()).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    cluster.fh.advance(Duration::from_millis(500)).await;
    let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;
    assert_eq!(cluster.limiter.held(TRUNK), 1, "the call holds its set");

    cluster.kill(&placement.primary, &placement.backup);
    let killed = Instant::now();
    if info {
        advance_until(&cluster, killed, KILL_TO_INFO).await;
        let mut info = dialog.request(InDialogMethod::Info, None).await;
        bob.receive("INFO").await.respond(200, "OK").await;
        info.expect(200).await;
    }

    advance_until(&cluster, killed, READ_AT).await;
    assert_eq!(
        cluster.node(&placement.backup).active_calls(),
        0,
        "no copy of the quiet call is resident on the survivor"
    );
    let stats = cluster.limiter.stats();
    assert_eq!(stats.lease_expired_calls, 0, "no set lapsed while the call is up");
    assert_eq!(cluster.limiter.held(TRUNK), 1, "the live call's set is counted past the lease");

    advance_until(&cluster, killed, BYE_AT).await;
    let mut bye = dialog.bye().await;
    bob.receive_tolerating("BYE", &["OPTIONS"]).await.respond(200, "OK").await;
    bye.expect_tolerating(200, &["OPTIONS"]).await;
    let drained = cluster.fh.settle_terminal(async || cluster.is_clear_of(&call_ref).await).await;
    assert!(drained, "the cluster forgets the call and the limiter holds no set");
    let stats = cluster.limiter.stats();
    assert_eq!(stats.lease_expired_calls, 0, "the BYE's end released the set, not its lease");
    assert_eq!(stats.reregistered_calls, 0, "no set was re-created: none lapsed");
    cluster.fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    assert_call_fully_over(&cluster.nodes(), &call_ref, &cluster.limiter).await;
    cluster.fh.assert_sip_rfc_clean(name);
    cluster.fh.tear_down().await;
}
