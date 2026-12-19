//! **A forked call's takeover dials no callee again.** The callee's side
//! forks: early dialogs ring under distinct To-tags and one fork answers 200
//! (RFC 3261 §12.1.2, §13.2.2.4). Once that 2xx is taken the dialling
//! INVITE's round is over, whatever early dialogs the other forks left, and
//! the backup's takeover copy seeds no client INVITE for it.
//!
//! ```text
//!   alice ─INVITE─▶ b1 ─INVITE─▶ bob ─180 fk1/fk2/fk3, 200 fk2─▶ b1 ─200─▶ alice ─ACK─▶
//!   alice ─BYE─▶ b1 ─200─▶ alice, ─BYE─▶ bob
//!                ✗ b1 killed, the BYE's turn left ✗
//!   b2 ─BYE─▶ bob ─200─▶ b2; bob is sent no INVITE
//! ```
//!
//! Beyond the failover sweep: the sweep's parties answer a stray INVITE and
//! pass; here the callee is sent none.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::time::Duration;

use failover_harness::cluster::{Cluster, ClusterRecipe};
use failover_harness::sweep::{ALICE, BOB};
use failover_harness::{assert_call_fully_over, TurnAt, TurnPoint};

use crate::call_terminate_on_backup::{ANSWER, OFFER};

/// The forks' To-tags; the middle one answers.
const FORKS: [&str; 3] = ["fk1", "fk2", "fk3"];
const WINNER: &str = "fk2";

/// The INVITEs `to` was sent in the run.
fn invites_to(cluster: &Cluster, to: SocketAddr) -> usize {
    cluster.fh.sip_entries().iter().filter(|e| e.to == to && e.opens_with("INVITE ")).count()
}

/// Each request `to` was sent in the run, as its method and To-tag, once.
fn requests_to(cluster: &Cluster, to: SocketAddr) -> BTreeSet<(String, String)> {
    cluster
        .fh
        .sip_entries()
        .iter()
        .filter(|e| e.to == to && !e.opens_with("SIP/2.0"))
        .map(|e| {
            let method = e.start_line().split(' ').next().unwrap_or_default().to_string();
            (method, sip_message::sniff::to_tag(&e.raw))
        })
        .collect()
}

/// The caller's BYE is answered and relayed, and the primary dies with that
/// turn's effects on the wire: the takeover copy ends the call with the BYE
/// its record holds, and the forks that never answered draw nothing.
#[tokio::test(start_paused = true)]
async fn a_forked_call_ended_as_its_primary_dies_rings_no_callee_again() {
    let name = "forked-call-ended-across-its-takeover";
    let recipe = ClusterRecipe::routing_to(BOB.parse().unwrap());
    let mut cluster = Cluster::start(name, &recipe).await;
    let alice = cluster.fh.agent("alice", ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    let placement = cluster.place_next_call(&alice, "b1");

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(cluster.proxy.addr()).send().await;
    let mut uas = bob.receive("INVITE").await;
    for tag in FORKS {
        uas.respond(180, "Ringing").with_to_tag(tag).await;
    }
    for _ in FORKS {
        call.expect(180).await;
    }
    cluster.fh.advance(Duration::from_millis(200)).await;
    uas.adopt_to_tag(WINNER);
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    cluster.fh.advance(Duration::from_millis(500)).await;
    let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;

    let ended = cluster.fh.turn_points().turns(&call_ref).len() + 1;
    let reached = cluster.fh.turn_points().arm(TurnAt { turn: ended, point: TurnPoint::Left });
    let mut bye = dialog.bye().await;
    let held = reached.await.expect("the BYE's turn leaves its effects");
    assert_eq!(held.node, placement.primary, "the BYE's effects leave the primary");
    cluster.kill(&placement.primary, &placement.backup);
    held.release();

    bye.expect(200).await;
    bob.receive("BYE").await.respond(200, "OK").await;
    let drained = cluster.fh.settle_terminal(async || cluster.is_clear_of(&call_ref).await).await;
    assert!(drained, "the cluster forgets the call");
    cluster.fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    assert_eq!(invites_to(&cluster, bob.addr()), 1, "the callee is sent the dialling INVITE alone");
    assert_call_fully_over(&cluster.nodes(), &call_ref, &cluster.limiter).await;
    cluster.fh.assert_sip_rfc_clean(name);
}

/// A fork rings and another answers with no provisional; the primary dies
/// with the 2xx's turn applied at the backup, before its effects leave (the
/// relayed 200, the ACK). The takeover copy completes the answer, and the
/// fork still ringing is released as the uncut call releases it: its late
/// 200 is ACKed and BYEd (§13.2.2.4), and nothing else reaches it.
#[tokio::test(start_paused = true)]
async fn a_fork_ringing_at_the_takeover_is_released_as_the_uncut_call_releases_it() {
    let uncut = losing_fork_answers_late("forked-loser-uncut", false).await;
    let cut = losing_fork_answers_late("forked-loser-across-its-takeover", true).await;
    assert_eq!(cut, uncut, "the callee is sent what the uncut call sends it");
}

/// The call of the case above, its primary killed at the 2xx's applied turn
/// when `kill`; each request the callee was sent.
async fn losing_fork_answers_late(name: &str, kill: bool) -> BTreeSet<(String, String)> {
    const CAROL: &str = "carol";
    const ANSWERING: &str = "bob";
    let recipe = ClusterRecipe::routing_to(BOB.parse().unwrap());
    let mut cluster = Cluster::start(name, &recipe).await;
    let alice = cluster.fh.agent("alice", ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    let placement = cluster.place_next_call(&alice, "b1");

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(cluster.proxy.addr()).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(180, "Ringing").with_to_tag(CAROL).await;
    call.expect(180).await;
    cluster.fh.advance(Duration::from_millis(200)).await;
    let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;

    let answered = cluster.fh.turn_points().turns(&call_ref).len() + 1;
    let reached = kill.then(|| {
        cluster.fh.turn_points().arm(TurnAt { turn: answered, point: TurnPoint::Applied })
    });
    uas.adopt_to_tag(ANSWERING);
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    if let Some(reached) = reached {
        let held = reached.await.expect("the backup applies the 2xx's turn");
        assert_eq!(held.node, placement.backup, "held where the backup applied the write");
        cluster.kill(&placement.primary, &placement.backup);
        held.release();
    }
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    cluster.fh.advance(Duration::from_millis(500)).await;

    uas.respond(200, "OK").with_to_tag(CAROL).with_sdp(ANSWER).await;
    bob.receive("ACK").await;
    bob.receive_tolerating("BYE", &["OPTIONS"]).await.respond(200, "OK").await;
    cluster.fh.advance(Duration::from_millis(500)).await;

    let mut bye = dialog.bye().await;
    bob.receive_tolerating("BYE", &["OPTIONS"]).await.respond(200, "OK").await;
    bye.expect_tolerating(200, &["OPTIONS"]).await;
    let drained = cluster.fh.settle_terminal(async || cluster.is_clear_of(&call_ref).await).await;
    assert!(drained, "[{name}] the cluster forgets the call");
    cluster.fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    assert_eq!(invites_to(&cluster, bob.addr()), 1, "[{name}] the callee is sent one INVITE");
    assert_call_fully_over(&cluster.nodes(), &call_ref, &cluster.limiter).await;
    cluster.fh.assert_sip_rfc_clean(name);
    requests_to(&cluster, bob.addr())
}
