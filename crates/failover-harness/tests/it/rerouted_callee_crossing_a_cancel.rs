//! **A callee the backup dialled is ended, once the primary is back, by the BYE
//! he would take without its return.** The backup takes the call over while the
//! first callee rings, dials a second on his refusal, and CANCELs the second as
//! the caller gives up. The primary restarts and takes the ending call back; the
//! second callee's 200, which crossed the CANCEL (RFC 3261 §9.1), reaches it. The
//! BYE it draws numbers above the INFO the backup relayed him (§12.2.1.1), and
//! states the CANCEL's `Reason` (RFC 3326 §2). He is sent no second INVITE.
//!
//! ```text
//!   alice ─INVITE─▶ b1 ─INVITE─▶ bob ─180─▶      ✗ b1 is lost
//!   bob ─486─▶ b2 ─INVITE─▶ bob2 ─180─▶ · alice ─INFO─▶ b2 ─INFO─▶ bob2
//!   bob2 ─200 INVITE─▶ (on its way) · alice ─CANCEL─▶ b2 ─CANCEL─▶ bob2
//!                ✓ b1 is back, and takes the call back
//!   the 200 ─▶ b1 ─ACK, BYE─▶ bob2 ─200─▶
//! ```
//!
//! A second callee who had answered nothing is CANCELled on the 180 that reaches the
//! returned primary (§9.1).
//!
//! One worker is lost, and it returns with the 200 [`ON_ITS_WAY`]; the sync level
//! is `applied`, and no verdict here depends on in-order draining.
//!
//! Beyond the failover sweep: a leg the backup dialled, met by the returned
//! primary, and the lines of the BYE that ends it.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{CallTreatment, NewCallResponse, ScriptedDecisionEngine};
use b2bua::repl::SyncLevel;
use failover_harness::cluster::{Cluster, ClusterRecipe};
use failover_harness::sweep::{ALICE, BOB, BOB2};
use failover_harness::{assert_call_fully_over, WorkerHealth};
use scenario_harness::Agent;
use sip_message::generators::InDialogMethod;
use sip_message::header::HeaderName;
use sip_message::SipRequest;

use crate::call_terminate_on_backup::{ANSWER, OFFER};

const PRIMARY: &str = "b1";
/// A turn is replicated, and its messages left, this long after it.
const WRITTEN: Duration = Duration::from_millis(300);
/// How long the second callee's 200 is on its way.
const ON_ITS_WAY: Duration = Duration::from_secs(4);
/// The cause the caller's CANCEL states.
const HER_CAUSE: &str = "Q.850;cause=31;text=\"hers\"";

/// Every call routed to bob, and on his refusal to bob2.
fn rerouting_on_refusal() -> ClusterRecipe {
    ClusterRecipe::deciding(|_| {
        Arc::new(
            ScriptedDecisionEngine::builder()
                .fallback(|_| {
                    let mut route = route_to("127.0.0.1", 5070);
                    route.callback_context = Some("reroute-on-failure".into());
                    NewCallResponse::Route(route)
                })
                .on_failure(|_| CallTreatment::Route(route_to("127.0.0.1", 5071)))
                .build(),
        )
    })
}

/// The lines of `bye` named `name`.
fn lines(bye: &SipRequest, name: HeaderName) -> Vec<String> {
    bye.raw_text(name).map(|line| line.as_str().to_string()).collect()
}

/// The requests of `method` sent to `who`, a copy of one on its branch counted once
/// (RFC 3261 §17.2.3).
fn heard(who: &Agent, method: &str) -> usize {
    let sent = |line: String| line.split(' ').next() == Some(method);
    let requests = who.wire_view();
    let of_method = requests.iter().filter(|e| sent(e.start_line()));
    of_method.map(|e| sip_message::sniff::via_branch(&e.raw)).collect::<BTreeSet<_>>().len()
}

/// The CSeq, the `Reason` and the Request-URI of the BYE that ends bob2, his 200 on
/// its way as [`PRIMARY`] is `back` or not. The caller hears three 180s: bob's, its
/// repeat by the backup as it takes the call over, and bob2's, on a dialog of his own.
async fn bye_of_the_second_callee(back: bool) -> (u32, Vec<String>, String) {
    let name = format!("rerouted-crossing-back-{back}");
    let mut cluster = Cluster::start_at(&name, &rerouting_on_refusal(), SyncLevel::Applied).await;
    let alice = cluster.fh.agent("alice", ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    let bob2 = cluster.fh.agent("bob2", BOB2).await;
    cluster.place_next_call(&alice, PRIMARY);

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(cluster.proxy.addr()).send().await;
    let mut refusing = bob.receive("INVITE").await;
    refusing.respond(180, "Ringing").await;
    call.expect(180).await;
    cluster.fh.advance(WRITTEN).await;
    let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;

    cluster.kill_unannounced(PRIMARY);
    cluster.proxy.set_health(PRIMARY, WorkerHealth::Dead);
    refusing.respond(486, "Busy Here").await;
    bob.receive("ACK").await;
    call.expect(180).await;
    let mut answering = bob2.receive("INVITE").await;
    answering.respond(180, "Ringing").await;
    let his = call.expect(180).await;
    let mut with_him = call.fork_dialog(&his);
    let mut info = with_him.send_request(InDialogMethod::Info).send().await;
    bob2.receive("INFO").await.respond(200, "OK").await;
    info.expect(200).await;
    cluster.fh.advance(WRITTEN).await;

    cluster.fh.slow_signalling("bob2", bob2.addr(), ON_ITS_WAY);
    answering.respond(200, "OK").with_sdp(ANSWER).await;
    call.cancel_stating(&[("Reason", HER_CAUSE)]).await.expect(200).await;
    call.expect(487).await;
    bob2.receive("CANCEL").await.respond(200, "OK").await;
    cluster.fh.advance(WRITTEN).await;

    if back {
        cluster.restart_in_place(PRIMARY).await;
        let node = cluster.node(PRIMARY);
        let step = Duration::from_millis(50);
        let ready = cluster.fh.pump_until(step, ON_ITS_WAY / 2, async || node.is_ready());
        assert!(ready.await, "the primary is ready ahead of the 200");
        cluster.proxy.set_health(PRIMARY, WorkerHealth::Alive);
    }
    cluster.fh.advance(ON_ITS_WAY).await;

    bob2.receive("ACK").await;
    let mut bye = bob2.receive("BYE").await;
    let ended = bye.request().clone();
    bye.respond(200, "OK").await;
    cluster.fh.restore_signalling("bob2", bob2.addr());
    if !back {
        cluster.restart_in_place(PRIMARY).await;
        cluster.fh.advance(Duration::from_secs(5)).await;
        cluster.proxy.set_health(PRIMARY, WorkerHealth::Alive);
    }
    let clear = cluster.fh.settle_terminal(async || cluster.is_clear_of(&call_ref).await).await;
    assert!(clear, "{name}: the cluster forgets the call");
    cluster.fh.linger_peers(&[&alice, &bob, &bob2], Duration::from_secs(3)).await;
    for method in ["INVITE", "CANCEL", "ACK", "BYE"] {
        assert_eq!(heard(&bob2, method), 1, "{name}: bob2 is sent one {method}");
    }
    assert_call_fully_over(&cluster.nodes(), &call_ref, &cluster.limiter).await;
    cluster.fh.assert_sip_rfc_clean(&name);
    cluster.fh.tear_down().await;
    (ended.cseq().seq(), lines(&ended, HeaderName::Reason), ended.request_uri().to_string())
}

#[tokio::test(start_paused = true)]
async fn the_returned_primary_ends_the_backups_callee_as_the_backup_does() {
    let by_the_backup = bye_of_the_second_callee(false).await;
    assert_eq!(by_the_backup.0, 3, "the BYE is above the INFO");
    assert_eq!(by_the_backup.1, [HER_CAUSE]);
    assert_eq!(bye_of_the_second_callee(true).await, by_the_backup);
}

/// The second callee had answered nothing as the caller gave up: his CANCEL waits for
/// his first provisional (RFC 3261 §9.1), which reaches the returned primary.
#[tokio::test(start_paused = true)]
async fn the_returned_primary_cancels_the_backups_callee_who_rings_at_last() {
    let name = "rerouted-silent-callee-cancelled";
    let mut cluster = Cluster::start_at(name, &rerouting_on_refusal(), SyncLevel::Applied).await;
    let alice = cluster.fh.agent("alice", ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    let bob2 = cluster.fh.agent("bob2", BOB2).await;
    cluster.place_next_call(&alice, PRIMARY);

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(cluster.proxy.addr()).send().await;
    let mut refusing = bob.receive("INVITE").await;
    refusing.respond(180, "Ringing").await;
    call.expect(180).await;
    cluster.fh.advance(WRITTEN).await;
    let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;

    cluster.kill_unannounced(PRIMARY);
    cluster.proxy.set_health(PRIMARY, WorkerHealth::Dead);
    refusing.respond(486, "Busy Here").await;
    bob.receive("ACK").await;
    let mut silent = bob2.receive("INVITE").await;
    call.expect(180).await;
    cluster.fh.advance(WRITTEN).await;
    call.cancel().await.expect(200).await;
    call.expect(487).await;
    cluster.fh.advance(WRITTEN).await;
    cluster.restart_in_place(PRIMARY).await;
    let node = cluster.node(PRIMARY);
    let ready = cluster.fh.pump_until(WRITTEN, ON_ITS_WAY, async || node.is_ready()).await;
    assert!(ready, "the primary is ready ahead of the ringing");
    cluster.proxy.set_health(PRIMARY, WorkerHealth::Alive);

    assert_eq!(heard(&bob2, "CANCEL"), 0, "no provisional released it");
    silent.respond(180, "Ringing").await;
    bob2.receive("CANCEL").await.respond(200, "OK").await;
    silent.respond(487, "Request Terminated").await;
    bob2.receive("ACK").await;
    let clear = cluster.fh.settle_terminal(async || cluster.is_clear_of(&call_ref).await).await;
    assert!(clear, "the cluster forgets the call");
    cluster.fh.linger_peers(&[&alice, &bob, &bob2], Duration::from_secs(3)).await;
    for method in ["INVITE", "CANCEL", "ACK"] {
        assert_eq!(heard(&bob2, method), 1, "bob2 is sent one {method}");
    }
    assert_call_fully_over(&cluster.nodes(), &call_ref, &cluster.limiter).await;
    cluster.fh.assert_sip_rfc_clean(name);
    cluster.fh.tear_down().await;
}
