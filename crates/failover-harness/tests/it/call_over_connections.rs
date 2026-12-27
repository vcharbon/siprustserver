//! **A call over TCP through the front proxy.** The proxy holds the parties'
//! connections and hands their messages to the worker of the call over its link; what
//! each party reads names the proxy's outside address over TCP, and nothing of the link.
//!
//! ```text
//!   alice ══TCP══ proxy ══link══ b1 ══link══ proxy ══TCP══ bob
//!   alice ══TCP══ proxy ══link══ b1 ───UDP── proxy ───UDP── bob
//! ```
//!
//! Beyond the failover sweep: a worker is lost in one quiet call alone.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{CallDecisionEngine, NewCallResponse, ScriptedDecisionEngine};
use failover_harness::assert_call_fully_over;
use failover_harness::cluster::{Cluster, ClusterRecipe, OUTSIDE, PROXY, WORKERS};
use failover_harness::sweep::{ALICE, BOB};
use scenario_harness::Agent;
use sip_message::generators::InDialogMethod;
use sip_message::header::HeaderName;
use sip_message::outside::X_SIPRUST_OUTSIDE;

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

/// Alice is behind a NAT: her answers reach her on the connection she opened or not at
/// all (RFC 3261 §18.2.2).
#[tokio::test(start_paused = true)]
async fn a_caller_nobody_can_connect_to_is_answered_on_its_connection() {
    let name = "call-over-tcp-behind-a-nat";
    let cluster = Cluster::start_over_tcp(name, &to_bob_over("udp"), &[ALICE]).await;
    let alice = cluster.fh.agent("alice", ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    cluster.fh.is_reached_by_nobody(at(ALICE));

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(at(OUTSIDE)).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;
    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    ends_clean(cluster, name, &call_ref, &[&alice, &bob]).await;
}

/// The worker of a quiet call dies: the other serves the call on the connections the
/// proxy still holds, at the outside address alice called.
#[tokio::test(start_paused = true)]
async fn a_quiet_call_over_tcp_goes_on_at_its_outside_address_on_the_other_worker() {
    for ends_it in ["alice", "bob"] {
        let name = format!("call-over-tcp-taken-over-{ends_it}");
        let mut cluster = Cluster::start_over_tcp(&name, &to_bob_over("tcp"), &[ALICE, BOB]).await;
        let alice = cluster.fh.agent("alice", ALICE).await;
        let bob = cluster.fh.agent("bob", BOB).await;
        let mut call = alice.invite(&bob).with_sdp(OFFER).through(at(OUTSIDE)).send().await;
        let mut uas = bob.receive("INVITE").await;
        let (primary, backup) = failover_harness::worker_ordinals(uas.request());
        uas.respond(200, "OK").with_sdp(ANSWER).await;
        call.expect(200).await;
        let mut callers = call.ack().await;
        bob.receive("ACK").await;
        let mut callees = uas.dialog();
        let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;
        cluster.fh.advance(Duration::from_secs(1)).await;
        cluster.kill(&primary, &backup);
        cluster.fh.advance(Duration::from_secs(1)).await;

        let mut info = callers.request(InDialogMethod::Info, None).await;
        bob.receive("INFO").await.respond(200, "OK").await;
        info.expect(200).await;
        let (dialog, other) =
            if ends_it == "alice" { (&mut callers, &bob) } else { (&mut callees, &alice) };
        let mut bye = dialog.bye().await;
        let mut ended = other.receive("BYE").await;
        assert_eq!(ended.request().top_via().transport(), "TCP");
        ended.respond(200, "OK").await;
        bye.expect(200).await;
        ends_clean(cluster, &name, &call_ref, &[&alice, &bob]).await;
    }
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
    let on_link = cluster.fh.sip_entries().iter().any(|entry| {
        let ends = (entry.from, entry.to);
        let to_a_worker = WORKERS.iter().any(|(_, worker)| ends == (at(PROXY), at(worker)));
        to_a_worker && String::from_utf8_lossy(&entry.raw).starts_with("INVITE ")
    });
    assert!(on_link, "what goes over the link is recorded as SIP");
    ends_clean(cluster, name, &call_ref, &[&alice, &bob]).await;
}

/// Alice and bob each write the header by which the proxy and a worker state whose a
/// message is, in the name of somebody else: the call is theirs all the same, and
/// neither reads it of the other.
#[tokio::test(start_paused = true)]
async fn the_header_of_the_link_written_by_a_party_reaches_nobody() {
    let forged = "tls/198.51.100.1:5061;peer=victim.example";
    for (over, front, streams) in
        [("tcp", OUTSIDE, &[ALICE, BOB][..]), ("udp", OUTSIDE, &[ALICE]), ("tcp", PROXY, &[BOB])]
    {
        let name = format!("call-forged-origin-{over}-{}", at(front).port());
        let cluster = Cluster::start_over_tcp(&name, &to_bob_over(over), streams).await;
        let alice = cluster.fh.agent("alice", ALICE).await;
        let bob = cluster.fh.agent("bob", BOB).await;

        let invite = alice.invite(&bob).with_sdp(OFFER).with_header(X_SIPRUST_OUTSIDE, forged);
        let mut call = invite.through(at(front)).send().await;
        let mut uas = bob.receive("INVITE").await;
        let stated = || HeaderName::from(X_SIPRUST_OUTSIDE);
        assert_eq!(uas.request().raw(stated()).next(), None, "{name}: bob");
        let answer = uas.respond(200, "OK").with_sdp(ANSWER);
        answer.with_header(X_SIPRUST_OUTSIDE, forged).await;
        assert_eq!(call.expect(200).await.raw(stated()).next(), None, "{name}: alice");
        let mut dialog = call.ack().await;
        bob.receive("ACK").await;
        let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;
        let mut bye = dialog.bye().await;
        bob.receive("BYE").await.respond(200, "OK").await;
        bye.expect(200).await;
        ends_clean(cluster, &name, &call_ref, &[&alice, &bob]).await;
    }
}

/// The call is forgotten by the whole cluster, and everybody kept to the RFCs.
async fn ends_clean(cluster: Cluster, name: &str, call_ref: &str, parties: &[&Agent]) {
    let over = cluster.fh.settle_terminal(async || cluster.is_clear_of(call_ref).await).await;
    assert!(over, "the cluster forgets the call");
    cluster.fh.linger_peers(parties, Duration::from_secs(3)).await;
    assert_call_fully_over(&cluster.nodes(), call_ref, &cluster.limiter).await;
    cluster.fh.assert_sip_rfc_clean(name);
    cluster.fh.tear_down().await;
}
