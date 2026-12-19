//! **A forked call's takeover dials no callee again.** The callee's side
//! forks: early dialogs ring under distinct To-tags (RFC 3261 §12.1.2), and
//! the leg takes a final. Once the leg holds it, the backup's takeover copy
//! sends the dialling INVITE again for no early dialog another fork left: a
//! later 2xx of that fork is a straggler it ACKs and BYEs (§13.2.2.4), and a
//! non-2xx ends the early dialogs (§13.2.2.3).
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

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{CallDecisionEngine, CallTreatment, NewCallResponse, ScriptedDecisionEngine};
use call::LimiterEntry;
use failover_harness::cluster::{Cluster, ClusterRecipe, TRUNK};
use failover_harness::sweep::{ALICE, BOB, BOB2};
use failover_harness::{assert_call_fully_over, TurnAt, TurnPoint};

use crate::call_terminate_on_backup::{ANSWER, OFFER};

/// The forks' To-tags; the middle one answers.
const FORKS: [&str; 3] = ["fk1", "fk2", "fk3"];
const WINNER: &str = "fk2";

/// The INVITEs `to` was sent in the run.
fn invites_to(cluster: &Cluster, to: SocketAddr) -> usize {
    cluster.fh.sip_entries().iter().filter(|e| e.to == to && e.opens_with("INVITE ")).count()
}

/// Every request `to` was sent in the run, as its method and To-tag, each
/// copy counted, sorted.
fn requests_to(cluster: &Cluster, to: SocketAddr) -> Vec<(String, String)> {
    let mut requests: Vec<_> = cluster
        .fh
        .sip_entries()
        .iter()
        .filter(|e| e.to == to && !e.opens_with("SIP/2.0"))
        .map(|e| {
            let method = e.start_line().split(' ').next().unwrap_or_default().to_string();
            (method, sip_message::sniff::to_tag(&e.raw))
        })
        .collect();
    requests.sort();
    requests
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
    cluster.fh.tear_down().await;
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
async fn losing_fork_answers_late(name: &str, kill: bool) -> Vec<(String, String)> {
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
    cluster.fh.tear_down().await;
    requests_to(&cluster, bob.addr())
}

/// A fork rings and another answers; the ringing fork's late 200 draws one
/// turn holding its ACK and its BYE (§13.2.2.4), and the primary dies with
/// that turn applied at the backup, before either leaves. The takeover copy
/// sends the ACK its record holds before it sends that BYE again: the callee
/// sees its 2xx acknowledged before the request that ends its dialog.
#[tokio::test(start_paused = true)]
async fn a_late_forks_ack_and_bye_lost_with_the_primary_leave_the_takeover_in_order() {
    const CAROL: &str = "carol";
    let name = "forked-straggler-ack-bye-across-its-takeover";
    let recipe = ClusterRecipe::routing_to(BOB.parse().unwrap());
    let mut cluster = Cluster::start(name, &recipe).await;
    let alice = cluster.fh.agent("alice", ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    let placement = cluster.place_next_call(&alice, "b1");

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(cluster.proxy.addr()).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(180, "Ringing").with_to_tag(CAROL).await;
    call.expect(180).await;
    uas.adopt_to_tag(WINNER);
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    cluster.fh.advance(Duration::from_millis(500)).await;
    let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;

    let straggled = cluster.fh.turn_points().turns(&call_ref).len() + 1;
    let reached =
        cluster.fh.turn_points().arm(TurnAt { turn: straggled, point: TurnPoint::Applied });
    uas.respond(200, "OK").with_to_tag(CAROL).with_sdp(ANSWER).await;
    let held = reached.await.expect("the backup applies the late 2xx's turn");
    assert_eq!(held.node, placement.backup, "held where the backup applied the write");
    cluster.kill(&placement.primary, &placement.backup);
    held.release();

    let mut bye_answered = false;
    for _ in 0..8 {
        cluster.fh.advance(Duration::from_millis(100)).await;
        while let Some(scenario_harness::Inbound::Request(mut r)) = bob.take_queued_inbound().await
        {
            if r.request().method().as_str() == "BYE" {
                r.respond(200, "OK").await;
                bye_answered = true;
            }
        }
        if bye_answered {
            break;
        }
    }
    assert!(bye_answered, "the straggler's BYE reaches the callee");
    let to_carol: Vec<String> = cluster
        .fh
        .sip_entries()
        .into_iter()
        .filter(|e| e.to == bob.addr() && sip_message::sniff::to_tag(&e.raw) == CAROL)
        .map(|e| String::from_utf8_lossy(&e.raw).split(' ').next().unwrap_or("").to_string())
        .collect();
    assert_eq!(
        to_carol.first().map(String::as_str),
        Some("ACK"),
        "the late fork's 2xx is acknowledged before its BYE, on the wire: {to_carol:?}"
    );

    let mut bye = dialog.bye().await;
    bob.receive_tolerating("BYE", &["OPTIONS"]).await.respond(200, "OK").await;
    bye.expect_tolerating(200, &["OPTIONS"]).await;
    let drained = cluster.fh.settle_terminal(async || cluster.is_clear_of(&call_ref).await).await;
    assert!(drained, "the cluster forgets the call");
    cluster.fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    assert_call_fully_over(&cluster.nodes(), &call_ref, &cluster.limiter).await;
    cluster.fh.assert_sip_rfc_clean(name);
    cluster.fh.tear_down().await;
}

/// Every call routed to bob holding one limiter set; a failure of that leg
/// reroutes the call to bob2.
fn rerouting_on_failure() -> ClusterRecipe {
    ClusterRecipe::deciding(|_| -> Arc<dyn CallDecisionEngine> {
        Arc::new(
            ScriptedDecisionEngine::builder()
                .fallback(|_| {
                    let mut r = route_to("127.0.0.1", 5070);
                    r.call_limiter = vec![LimiterEntry { id: TRUNK.into(), limit: 8 }];
                    r.callback_context = Some("reroute-on-failure".into());
                    NewCallResponse::Route(r)
                })
                .on_failure(|_| CallTreatment::Route(route_to("127.0.0.1", 5071)))
                .build(),
        )
    })
}

/// A fork rings, then the callee refuses the call 486, which the failure
/// consult reroutes to bob2; the primary dies with the 486's turn applied at
/// the backup, before its effects leave (the ACK of the 486). The takeover
/// copy ACKs the 486 the callee repeats for want of its ACK (§17.1.1.3),
/// sends the callee no INVITE again, and the rerouted call is answered and
/// ended.
#[tokio::test(start_paused = true)]
async fn a_rejection_behind_a_ringing_fork_is_acked_by_the_takeover_with_no_new_invite() {
    let name = "forked-rejection-across-its-takeover";
    let mut cluster = Cluster::start(name, &rerouting_on_failure()).await;
    let alice = cluster.fh.agent("alice", ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    let bob2 = cluster.fh.agent("bob2", BOB2).await;
    let placement = cluster.place_next_call(&alice, "b1");

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(cluster.proxy.addr()).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(180, "Ringing").with_to_tag(FORKS[0]).await;
    call.expect(180).await;
    cluster.fh.advance(Duration::from_millis(200)).await;
    let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;

    let refused = cluster.fh.turn_points().turns(&call_ref).len() + 1;
    let reached = cluster.fh.turn_points().arm(TurnAt { turn: refused, point: TurnPoint::Applied });
    uas.respond(486, "Busy Here").await;
    let held = reached.await.expect("the backup applies the 486's turn");
    assert_eq!(held.node, placement.backup, "held where the backup applied the write");
    cluster.kill(&placement.primary, &placement.backup);
    held.release();

    cluster.fh.advance(Duration::from_millis(500)).await;
    assert!(bob.repeat_unacked_finals().await, "the callee's 486 awaits its ACK");
    bob.receive("ACK").await;
    let mut rerouted = bob2.receive("INVITE").await;
    rerouted.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob2.receive("ACK").await;
    cluster.fh.advance(Duration::from_millis(500)).await;

    let mut bye = dialog.bye().await;
    bob2.receive_tolerating("BYE", &["OPTIONS"]).await.respond(200, "OK").await;
    bye.expect_tolerating(200, &["OPTIONS"]).await;
    let drained = cluster.fh.settle_terminal(async || cluster.is_clear_of(&call_ref).await).await;
    assert!(drained, "the cluster forgets the call");
    cluster.fh.linger_peers(&[&alice, &bob, &bob2], Duration::from_secs(3)).await;
    assert_eq!(invites_to(&cluster, bob.addr()), 1, "the callee is sent the dialling INVITE alone");
    assert_call_fully_over(&cluster.nodes(), &call_ref, &cluster.limiter).await;
    cluster.fh.assert_sip_rfc_clean(name);
    cluster.fh.tear_down().await;
}
