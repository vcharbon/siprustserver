//! **A call over TCP through the front proxy.** The proxy holds the parties'
//! connections and hands their messages to the worker of the call over its link; what
//! each party reads names the proxy's outside address over TCP, and nothing of the link.
//!
//! ```text
//!   alice ══TCP══ proxy ══link══ b1 ══link══ proxy ══TCP══ bob
//!   alice ══TCP══ proxy ══link══ b1 ───UDP── proxy ───UDP── bob
//! ```
//!
//! Beyond the failover sweep: no worker is lost here.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{CallDecisionEngine, NewCallResponse, ScriptedDecisionEngine};
use failover_harness::assert_call_fully_over;
use failover_harness::cluster::{Cluster, ClusterRecipe, OUTSIDE, WORKERS};
use failover_harness::sweep::{ALICE, BOB};
use sip_message::generators::InDialogMethod;
use sip_message::header::HeaderName;

use crate::call_terminate_on_backup::{ANSWER, OFFER};

fn at(addr: &str) -> SocketAddr {
    addr.parse().expect("an address")
}

/// Every call routed to bob over `transport`.
fn to_bob_over(transport: &'static str) -> ClusterRecipe {
    ClusterRecipe::deciding(move |_| -> Arc<dyn CallDecisionEngine> {
        let route = move |_: &_| {
            let bob = at(BOB);
            let mut route = route_to(&bob.ip().to_string(), bob.port());
            route.destination.transport = Some(transport.into());
            NewCallResponse::Route(route)
        };
        Arc::new(ScriptedDecisionEngine::builder().fallback(route).build())
    })
}

#[tokio::test(start_paused = true)]
async fn a_call_of_two_parties_over_tcp_lives_and_ends() {
    let name = "call-over-tcp-both-sides";
    let cluster = Cluster::start_over_tcp(name, &to_bob_over("tcp"), &[ALICE, BOB]).await;
    lives_and_ends(cluster, name, "TCP").await;
}

#[tokio::test(start_paused = true)]
async fn a_caller_over_tcp_reaches_a_callee_over_udp() {
    let name = "call-over-tcp-to-udp";
    let cluster = Cluster::start_over_tcp(name, &to_bob_over("udp"), &[ALICE]).await;
    lives_and_ends(cluster, name, "UDP").await;
}

/// Alice, over TCP, calls bob, each sends a request within the dialog, and bob hangs up.
async fn lives_and_ends(cluster: Cluster, name: &str, bobs: &str) {
    for (ordinal, worker) in WORKERS {
        assert!(cluster.proxy.is_linked_to(at(worker)), "the link of {ordinal}");
    }
    let alice = cluster.fh.agent("alice", ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(at(OUTSIDE)).send().await;
    let mut uas = bob.receive("INVITE").await;
    assert_eq!(uas.request().top_via().transport(), bobs);
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    let answered = call.expect(200).await;
    let contact = answered.raw(HeaderName::Contact).next().expect("a Contact").to_string();
    assert!(contact.contains(OUTSIDE), "{contact}");
    assert!(contact.contains("transport=tcp"), "{contact}");
    let mut callers = call.ack().await;
    let ack = bob.receive("ACK").await;
    let mut callees = uas.dialog();
    drop(ack);

    let mut info = callers.request(InDialogMethod::Info, None).await;
    bob.receive("INFO").await.respond(200, "OK").await;
    info.expect(200).await;
    let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;

    let mut bye = callees.bye().await;
    alice.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    let over = cluster.fh.settle_terminal(async || cluster.is_clear_of(&call_ref).await).await;
    assert!(over, "the cluster forgets the call");
    cluster.fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    assert_call_fully_over(&cluster.nodes(), &call_ref, &cluster.limiter).await;
    cluster.fh.assert_sip_rfc_clean(name);
    cluster.fh.tear_down().await;
}
