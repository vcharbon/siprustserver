//! **The ACK of a refusal the backup repeats frees the re-INVITE the stack
//! owes.** Under the early-media promotion the stack answers the caller
//! before the callee does, and refuses 491 a re-INVITE she sends in that
//! window. The callee's 200 then moves the media, and the re-INVITE that
//! tells her leaves only once her ACK of the 491 arrived (RFC 3261 §14.1).
//! The primary dies around that 491; the backup sends it again, and her ACK
//! of it frees the dialog as it would have on the primary.
//!
//! ```text
//!   alice ─INVITE─▶ b1 ─INVITE─▶ bob ─183─▶ b1 ─200─▶ alice ─ACK─▶ b1
//!   alice ─re-INVITE─▶ b1: 491, its write applied at b2   ✗ b1 killed ✗
//!   b2 ─491─▶ alice ─ACK─▶ b2 · bob ─200 (new media)─▶ b2 ─re-INVITE─▶ alice
//! ```
//!
//! Timing axes: the kill before the 491 leaves, or once it left with her ACK
//! lost at the dead primary; the callee's 200 after her ACK reached the
//! backup.
//!
//! Beyond the failover sweep: no sweep call has a re-INVITE owed behind a
//! refusal.

use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::route_to_with_18x;
use b2bua::decision::{NewCallResponse, ScriptedDecisionEngine};
use call::features::RelayFirst18xStrategy;
use failover_harness::cluster::{Cluster, ClusterRecipe};
use failover_harness::sweep::{ALICE, BOB};
use failover_harness::{assert_call_fully_over, TurnAt, TurnPoint, WorkerHealth};
use scenario_harness::Agent;
use sip_message::Method;

use crate::call_terminate_on_backup::{ANSWER, OFFER};
use crate::inflight_resend::last_request_sent;
use crate::thaw_after_a_takeover::requests_to;

/// The callee's answer in its 200: its media moved since its 183.
const MOVED: &str = "v=0\r\no=bob 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30000 RTP/AVP 0\r\n";
/// From the primary's death to the proxy reading it dead.
const READ_DEAD_WITHIN: Duration = Duration::from_secs(3);
/// Past the first rung of Timer G (RFC 3261 §17.2.1).
const PAST_THE_FIRST_REPEAT: Duration = Duration::from_secs(1);
/// From the callee's 200 to the re-INVITE nothing holds back.
const LEAVES_WITHIN: Duration = Duration::from_secs(2);

/// When the primary dies, around its 491.
#[derive(Clone, Copy, PartialEq)]
enum Dies {
    BeforeItLeaves,
    BeforeItsAck,
}

fn promoting() -> ClusterRecipe {
    ClusterRecipe::deciding(|_| {
        let bob = BOB.parse::<std::net::SocketAddr>().expect("an address");
        let route = move || {
            route_to_with_18x("127.0.0.1", bob.port(), RelayFirst18xStrategy::PromotePemTo200)
        };
        let engine = ScriptedDecisionEngine::builder();
        Arc::new(engine.fallback(move |_req| NewCallResponse::Route(route())).build())
    })
}

/// `party`'s transactions run for `span`: a final repeated to it is ACKed
/// again (RFC 3261 §17.1.1.2).
async fn transactions_run(cluster: &Cluster, party: &Agent, span: Duration) {
    let step = Duration::from_millis(200);
    for _ in 0..span.as_millis() / step.as_millis() {
        cluster.fh.advance(step).await;
        while party.take_queued_inbound().await.is_some() {}
    }
}

async fn owed_after(name: &str, dies: Dies) {
    let mut cluster = Cluster::start(name, &promoting()).await;
    let alice = cluster.fh.agent("alice", ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    let placement = cluster.place_next_call(&alice, "b1");
    let mut call = alice.invite(&bob).with_sdp(OFFER).through(cluster.proxy.addr()).send().await;
    let mut at_bob = bob.receive("INVITE").await;
    let early = at_bob.respond(183, "Session Progress").with_header("P-Early-Media", "sendrecv");
    early.with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    cluster.fh.advance(Duration::from_millis(500)).await;
    let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;

    let turn = cluster.fh.turn_points().turns(&call_ref).len() + 1;
    let point = match dies {
        Dies::BeforeItLeaves => TurnPoint::Applied,
        Dies::BeforeItsAck => TurnPoint::Left,
    };
    let reached = cluster.fh.turn_points().arm(TurnAt { turn, point });
    let mut reinvite = dialog.reinvite(Some(OFFER)).await;
    let held = reached.await.expect("the 491's turn");
    match dies {
        Dies::BeforeItLeaves => {
            cluster.kill(&placement.primary, &placement.backup);
            held.release();
            let (wire, dst) = last_request_sent(&cluster.fh, alice.addr(), &Method::Invite);
            alice.try_send_datagram(&wire, dst).await.expect("the re-INVITE goes again");
            reinvite.expect(491).await;
        }
        Dies::BeforeItsAck => {
            cluster.kill_unannounced(&placement.primary);
            held.release();
            reinvite.expect(491).await;
            cluster.fh.advance(READ_DEAD_WITHIN).await;
            cluster.proxy.set_health(&placement.primary, WorkerHealth::Dead);
            cluster.node(&placement.backup).simulate_peer_removed(&placement.primary);
        }
    }
    transactions_run(&cluster, &alice, PAST_THE_FIRST_REPEAT).await;

    let invited = requests_to(&cluster.fh, alice.addr(), "INVITE");
    at_bob.respond(200, "OK").with_sdp(MOVED).await;
    bob.receive("ACK").await;
    let left = cluster
        .fh
        .pump_until(Duration::from_millis(200), LEAVES_WITHIN, async || {
            requests_to(&cluster.fh, alice.addr(), "INVITE") > invited
        })
        .await;
    assert!(left, "her ACK of the 491 frees the re-INVITE the stack owes her");
    let mut resync = alice.receive("INVITE").await;
    let offered = String::from_utf8_lossy(resync.request().body()).to_string();
    assert!(offered.contains("m=audio 30000"), "it offers the callee's media: {offered}");
    resync.respond(200, "OK").with_sdp(OFFER).await;
    alice.receive("ACK").await;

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

#[tokio::test(start_paused = true)]
async fn the_primary_died_before_its_491_left() {
    owed_after("the_primary_died_before_its_491_left", Dies::BeforeItLeaves).await;
}

#[tokio::test(start_paused = true)]
async fn the_primary_died_before_the_ack_of_its_491() {
    owed_after("the_primary_died_before_the_ack_of_its_491", Dies::BeforeItsAck).await;
}
