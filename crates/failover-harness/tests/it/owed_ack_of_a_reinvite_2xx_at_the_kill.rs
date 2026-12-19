//! **The ACK a re-INVITE's 2xx was owed, applied at the backup but never sent
//! by the primary.** The caller's ACK of the callee's 2xx reaches the primary,
//! whose turn relaying it is applied at the backup; the primary dies, nobody
//! told, before the relayed ACK leaves. The callee repeats its 2xx for want of
//! the ACK (RFC 3261 §13.3.1.4), and the copies before the proxy's probe reads
//! the primary dead are lost with it. The caller's next request, an INFO after
//! that verdict and before the callee's next copy, takes the call over: the
//! copy sends the ACK its record holds before it relays the INFO, so the
//! callee sees its 2xx acknowledged before any later request on the dialog
//! (RFC 3261 §13.2.2.4, §14.1). Nobody hangs up past the callee's 64·T1, which
//! never gives up on its 2xx, and the caller's BYE ends the call with one CDR.
//!
//! ```text
//!   bob ─200 (re-INVITE)─▶ primary ─▶ alice ─ACK─▶ primary: written, applied at the backup
//!                          ✗ primary killed, unannounced, the ACK not sent ✗
//!   bob ─200 copies─▶ lost until the probe's verdict
//!   alice ─INFO─▶ backup: ACK ─▶ bob, then INFO ─▶ bob
//! ```
//!
//! Beyond the failover sweep (its `reinvite/applied/primary-killed-unannounced/
//! t7-applied` cell, where the caller's BYE takes the call over): a request
//! other than the BYE takes it over, and no party hangs up inside the callee's
//! 64·T1.

use std::time::Duration;

use b2bua::repl::SyncLevel;
use failover_harness::cluster::{Cluster, ClusterRecipe};
use failover_harness::sweep::{ALICE, BOB};
use failover_harness::{
    assert_call_fully_over, total_cdrs_for, Incident, Strike, TurnAt, TurnPoint, WorkerHealth,
};
use scenario_harness::{Agent, Inbound};
use sip_message::generators::InDialogMethod;
use sip_message::Method;
use tokio::time::Instant;

use crate::call_terminate_on_backup::{ANSWER, OFFER};

/// When the proxy's probe reads the killed primary dead, from the kill: the
/// latest verdict of its default probe (3.6 s).
const PROBE_READS_DEAD: Duration = Duration::from_millis(3_600);

/// When the caller sends her INFO, from the kill: past the probe's verdict,
/// seconds before the callee's next copy of its 2xx.
const INFO_AFTER: Duration = Duration::from_millis(3_800);

/// How long nobody hangs up, from the kill: past the callee's 64·T1 (32 s).
const NOBODY_HANGS_UP: Duration = Duration::from_secs(40);

/// The clock step the parties read their sockets at.
const STEP: Duration = Duration::from_millis(100);

/// Read the requests that reached `party`, answering each but an ACK 200,
/// and return them, each with its CSeq number. A copy of a final is left to
/// its absorption.
async fn requests_reaching(party: &Agent) -> Vec<(Method, u32)> {
    let mut seen = Vec::new();
    while let Some(inbound) = party.take_queued_inbound().await {
        let Inbound::Request(mut request) = inbound else { continue };
        let method = request.request().method().clone();
        seen.push((method.clone(), request.request().cseq().seq()));
        if method != Method::Ack {
            request.respond(200, "OK").await;
        }
    }
    seen
}

/// Advance the clock by `span` a [`STEP`] at a time, `bob` repeating its
/// unacknowledged finals on their ladder, and return the requests reaching
/// bob, answered as [`requests_reaching`] does; alice answers hers.
async fn idle(cluster: &Cluster, alice: &Agent, bob: &Agent, span: Duration) -> Vec<(Method, u32)> {
    let mut seen = Vec::new();
    let from = Instant::now();
    while from.elapsed() < span {
        cluster.fh.advance(STEP).await;
        bob.repeat_unacked_finals().await;
        seen.extend(requests_reaching(bob).await);
        requests_reaching(alice).await;
    }
    seen
}

#[tokio::test(start_paused = true)]
async fn a_takeover_acks_the_2xx_whose_ack_the_dead_primary_owed() {
    let name = "owed-ack-of-a-reinvite-2xx";
    let recipe = ClusterRecipe::routing_to(BOB.parse().expect("bob's address"));
    let mut cluster = Cluster::start_at(name, &recipe, SyncLevel::Applied).await;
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

    // ── The delayed-offer re-INVITE is answered; her ACK's turn is applied ───
    let mut reinvite = dialog.reinvite(None).await;
    let mut at_bob = bob.receive("INVITE").await;
    let round_cseq = at_bob.request().cseq().seq();
    at_bob.respond(200, "OK").with_sdp(ANSWER).await;
    reinvite.expect(200).await;
    cluster.fh.advance(Duration::from_millis(50)).await;
    let ack_turn = cluster.fh.turn_points().turns(&call_ref).len() + 1;
    let reached =
        cluster.fh.turn_points().arm(TurnAt { turn: ack_turn, point: TurnPoint::Applied });
    dialog.ack(Some(OFFER)).await;
    let held = reached.await.expect("the backup applies her ACK's turn");
    assert_eq!(held.node, placement.backup, "the applied sub-point is the backup's");

    // ── The primary dies, nobody told, before the relayed ACK leaves ─────────
    cluster.fh.strike(Strike::Incident {
        incident: Incident::PrimaryKilledUnannounced,
        in_window: false,
    });
    cluster.kill_unannounced(&placement.primary);
    held.release();
    let mut seen = idle(&cluster, &alice, &bob, PROBE_READS_DEAD).await;
    cluster.proxy.set_health(&placement.primary, WorkerHealth::Dead);
    seen.extend(idle(&cluster, &alice, &bob, INFO_AFTER - PROBE_READS_DEAD).await);
    assert!(seen.is_empty(), "nothing reaches the callee before the takeover: {seen:?}");

    // ── Her INFO takes the call over: the ACK first, then the INFO ───────────
    let mut info = dialog.request(InDialogMethod::Info, None).await;
    let sent = Instant::now();
    let mut seen = Vec::new();
    while !seen.iter().any(|(m, _)| *m == Method::Info) {
        assert!(sent.elapsed() < Duration::from_secs(1), "the INFO reaches the callee: {seen:?}");
        seen.extend(idle(&cluster, &alice, &bob, STEP).await);
    }
    info.expect(200).await;
    assert_eq!(
        seen.first(),
        Some(&(Method::Ack, round_cseq)),
        "the callee's 2xx at {round_cseq} is acknowledged before the INFO: {seen:?}"
    );

    // ── Nobody hangs up past the callee's 64·T1 ──────────────────────────────
    idle(&cluster, &alice, &bob, NOBODY_HANGS_UP).await;
    assert!(bob.given_up().is_empty(), "the callee gave up: {:?}", bob.given_up());

    // ── The caller hangs up; the dead primary leaves: one CDR, nothing left ──
    let mut bye = dialog.bye().await;
    bob.receive_tolerating("BYE", &["OPTIONS"]).await.respond(200, "OK").await;
    bye.expect_tolerating(200, &["OPTIONS"]).await;
    cluster.fh.depart(&placement.primary);
    let drained = cluster.fh.settle_terminal(async || cluster.is_clear_of(&call_ref).await).await;
    assert!(drained, "the cluster forgets the call");
    cluster.fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    assert_eq!(total_cdrs_for(&cluster.nodes(), &call_ref), 1, "one CDR");
    assert_call_fully_over(&cluster.nodes(), &call_ref, &cluster.limiter).await;
    cluster.fh.tear_down().await;
}
