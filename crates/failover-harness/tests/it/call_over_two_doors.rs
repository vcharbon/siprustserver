//! **A peer with two trunks to the front proxy, its outside addresses of one realm.** The
//! call was set up at the first address; once the peer is connected to the second alone, its
//! requests come there and what is for it leaves from there.
//!
//! ```text
//!   alice ──✗── first address ═╗
//!                              proxy ══link══ b1 ══link══ proxy ── bob
//!   alice ═════ second address ╝
//! ```
//!
//! Without a realm each address is a door of its own
//! (`a_request_at_the_other_address_acts_on_nothing`).

use std::time::Duration;

use b2bua::repl::SyncLevel;
use failover_harness::cluster::{Cluster, ClusterRecipe, OTHER_OUTSIDE, OUTSIDE};
use failover_harness::sweep::BOB;
use scenario_harness::{Agent, Dialog, ServerTxn};
use sip_message::generators::InDialogMethod;
use sip_message::Transport;
use sip_net::stream::TcpStreams;
use sip_net::StreamLimits;
use sip_net_testkit::RecordedSipEntry;
use sip_proxy::Closing;

use crate::call_over_connections::{at, ends_clean, to, OVER, TLS_ALICE, TLS_BOB};
use crate::call_terminate_on_backup::{ANSWER, OFFER};

/// Why alice's messages leave their route.
pub(crate) const ON_PURPOSE: &str =
    "her first trunk is down, and the second leads to the same peer";

pub(crate) fn to_bob() -> ClusterRecipe {
    of_one_realm(to(BOB, "udp"))
}

fn of_one_realm(recipe: ClusterRecipe) -> ClusterRecipe {
    ClusterRecipe { is_one_realm: true, ..recipe }
}

/// Alice calls bob at the first address, and he answers: her side of the call, and his.
async fn answered(cluster: &Cluster, alice: &Agent, bob: &Agent) -> (Dialog, Dialog) {
    let mut call = alice.invite(bob).with_sdp(OFFER).through(at(OUTSIDE)).send().await;
    let mut uas: ServerTxn = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let hers = call.ack().await;
    bob.receive("ACK").await;
    cluster.fh.advance(Duration::from_millis(200)).await;
    (hers, uas.dialog())
}

/// Bob asks alice something within the call, then hangs up: both reach her at the second
/// address, and her answers reach him.
async fn he_reaches_her(cluster: &Cluster, alice: &Agent, his: &mut Dialog) {
    let before = cluster.fh.sip_entries().len();
    let mut info = his.request(InDialogMethod::Info, None).await;
    alice.receive("INFO").await.respond(200, "OK").await;
    info.expect(200).await;
    let mut bye = his.bye().await;
    alice.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    let entries = cluster.fh.sip_entries().split_off(before);
    let is_from_there = |entry: &&RecordedSipEntry| {
        entry.from == at(OTHER_OUTSIDE) && entry.to.ip() == at(TLS_ALICE).ip()
    };
    assert_eq!(entries.iter().filter(is_from_there).count(), 2, "the request and the BYE");
}

#[tokio::test(start_paused = true)]
async fn her_requests_at_the_second_address_are_of_the_call() {
    for (transport, [alices, _], named) in OVER {
        let name = format!("call-over-{named}-second-trunk");
        let mut cluster = Cluster::start_over(transport, &name, &to_bob(), &[alices]).await;
        cluster.fh.allow_rfc_violation("mid-dialog-wire-destination", ON_PURPOSE);
        let alice = cluster.fh.agent("alice", alices).await;
        let bob = cluster.fh.agent("bob", BOB).await;
        let (mut hers, _) = answered(&cluster, &alice, &bob).await;
        let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;

        hers.goes_by(at(OTHER_OUTSIDE));
        let mut again = hers.request(InDialogMethod::Invite, Some(OFFER)).await;
        bob.receive("INVITE").await.respond(200, "OK").with_sdp(ANSWER).await;
        again.expect(200).await;
        hers.ack(None).await;
        bob.receive("ACK").await;
        let mut bye = hers.bye().await;
        bob.receive("BYE").await.respond(200, "OK").await;
        bye.expect(200).await;
        ends_clean(cluster, &name, &call_ref, &[&alice, &bob]).await;
    }
}

/// Nobody can connect to alice, and her connection to the first address is gone.
#[tokio::test(start_paused = true)]
async fn what_is_for_her_leaves_by_the_address_she_is_connected_to() {
    let name = "call-over-tls-reached-at-the-second-trunk";
    let cluster = Cluster::start_over(Transport::Tls, name, &to_bob(), &[TLS_ALICE]).await;
    let alice = cluster.fh.agent("alice", TLS_ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    let (_hers, mut his) = answered(&cluster, &alice, &bob).await;
    let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;
    cluster.fh.connects(at(TLS_ALICE), at(OTHER_OUTSIDE)).await;
    cluster.fh.is_lost_to(at(TLS_ALICE), at(OUTSIDE));
    cluster.fh.advance(Duration::from_millis(100)).await;
    he_reaches_her(&cluster, &alice, &mut his).await;
    ends_clean(cluster, name, &call_ref, &[&alice, &bob]).await;
}

/// The first address's proxy dies; bob opens another connection there at once, and she none:
/// she keeps the one to the second address, which the other proxy holds.
#[tokio::test(start_paused = true)]
async fn she_is_reached_at_the_second_address_once_the_first_proxy_is_dead() {
    let name = "call-over-tls-second-trunk-first-proxy-dead";
    let mut cluster = crossed(name, of_one_realm(to(TLS_BOB, "tls"))).await;
    let alice = cluster.fh.agent("alice", TLS_ALICE).await;
    let bob = cluster.fh.agent("bob", TLS_BOB).await;
    cluster.fh.is_reached_by_nobody(at(TLS_ALICE));
    let (_hers, mut his) = answered(&cluster, &alice, &bob).await;
    let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;
    cluster.fh.connects(at(TLS_ALICE), at(OTHER_OUTSIDE)).await;
    cluster.move_the_address_unnoticed();
    cluster.end_the_first_proxy();
    cluster.fh.connects(at(TLS_BOB), at(OUTSIDE)).await;
    cluster.fh.advance(Duration::from_secs(1)).await;
    he_reaches_her(&cluster, &alice, &mut his).await;
    ends_clean(cluster, name, &call_ref, &[&alice, &bob]).await;
}

/// The first address moves with nobody connected to it again. Its former proxy dials alice in
/// vain, and what it hands over leaves by the address she is connected to.
#[tokio::test(start_paused = true)]
async fn what_another_proxy_hands_over_leaves_by_the_address_she_is_connected_to() {
    let name = "call-over-tls-second-trunk-handed-over";
    let mut cluster = crossed(name, to_bob()).await;
    let alice = cluster.fh.agent("alice", TLS_ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    let (_hers, mut his) = answered(&cluster, &alice, &bob).await;
    let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;
    cluster.fh.connects(at(TLS_ALICE), at(OTHER_OUTSIDE)).await;
    cluster.move_the_address_unnoticed();
    cluster.fh.is_silent(at(TLS_ALICE));
    let known_dead = TcpStreams::default().idle_dead_within() + Duration::from_secs(1);
    cluster.fh.advance(known_dead).await;
    let from = tokio::time::Instant::now();
    he_reaches_her(&cluster, &alice, &mut his).await;
    let handed_over = StreamLimits::DEFAULT.connect_within;
    assert!(from.elapsed() >= handed_over, "nobody was dialled at the first address");
    ends_clean(cluster, name, &call_ref, &[&alice, &bob]).await;
}

/// The routes leave a proxy told to stop later than it expects: it closes the connections of
/// both parties, they connect to it again, and only then is the address led to the other
/// proxy. It closes those too before it exits, so the call goes on by the other one.
#[tokio::test(start_paused = true)]
async fn an_address_that_leaves_late_is_closed_again_before_the_exit() {
    let name = "call-over-tls-address-leaves-late";
    let mut cluster = crossed(name, to(TLS_BOB, "tls")).await;
    let alice = cluster.fh.agent("alice", TLS_ALICE).await;
    let bob = cluster.fh.agent("bob", TLS_BOB).await;
    let (mut hers, mut his) = answered(&cluster, &alice, &bob).await;
    let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;
    let (secs, a_while) = (Duration::from_secs, Duration::from_millis(500));

    let closing = Closing { routes_gone_after: secs(1), before_exit: secs(1) };
    cluster.drain_the_first_proxy(closing, secs(4));
    cluster.fh.advance(secs(1) + a_while).await;
    for party in [TLS_ALICE, TLS_BOB] {
        cluster.fh.connects(at(party), at(OUTSIDE)).await;
    }
    let mut info = hers.request(InDialogMethod::Info, None).await;
    bob.receive("INFO").await.respond(200, "OK").await;
    info.expect(200).await;
    cluster.move_the_address_unannounced();
    cluster.fh.advance(secs(2)).await;
    cluster.end_the_first_proxy();

    let mut info = his.request(InDialogMethod::Info, None).await;
    alice.receive("INFO").await.respond(200, "OK").await;
    info.expect(200).await;
    let mut bye = hers.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    ends_clean(cluster, name, &call_ref, &[&alice, &bob]).await;
}

async fn crossed(name: &str, recipe: ClusterRecipe) -> Cluster {
    let (over, parties) = (Transport::Tls, [TLS_ALICE, TLS_BOB]);
    Cluster::start_over_crossed_proxies(over, name, &recipe, &parties, SyncLevel::default()).await
}

/// A CANCEL goes where its INVITE went (RFC 3261 §9.1). One at the second address names no
/// transaction there: it is refused, bob goes on ringing, and the one she sends where she
/// owes it ends the call.
#[tokio::test(start_paused = true)]
async fn a_cancel_at_the_second_address_is_of_no_invite() {
    for (transport, [alices, _], named) in OVER {
        let name = format!("call-over-{named}-cancelled-at-the-second-trunk");
        let cluster = Cluster::start_over(transport, &name, &to_bob(), &[alices]).await;
        let alice = cluster.fh.agent("alice", alices).await;
        let bob = cluster.fh.agent("bob", BOB).await;
        let mut call = alice.invite(&bob).with_sdp(OFFER).through(at(OUTSIDE)).send().await;
        let mut uas = bob.receive("INVITE").await;
        uas.respond(180, "Ringing").await;
        call.expect(180).await;
        let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;

        let cancel = cancel_of_the_first_invite(&cluster);
        alice.try_send_datagram(cancel.as_bytes(), at(OTHER_OUTSIDE)).await.expect("sent");
        cluster.fh.advance(Duration::from_millis(400)).await;
        let from_there = |entry: &RecordedSipEntry| {
            let is_hers = (entry.from, entry.to) == (at(OTHER_OUTSIDE), at(alices));
            is_hers.then(|| String::from_utf8_lossy(&entry.raw)[..11].to_string())
        };
        let answers: Vec<_> = cluster.fh.sip_entries().iter().filter_map(from_there).collect();
        assert_eq!(answers, ["SIP/2.0 481"], "{name}");
        alice.recv_any().await.expect("that answer, read");

        let mut cancelled = call.cancel().await;
        cancelled.expect(200).await;
        call.expect(487).await;
        bob.receive("CANCEL").await.respond(200, "OK").await;
        uas.respond(487, "Request Terminated").await;
        ends_clean(cluster, &name, &call_ref, &[&alice, &bob]).await;
    }
}

/// The CANCEL of the first INVITE of the run (RFC 3261 §9.1).
pub(crate) fn cancel_of_the_first_invite(cluster: &Cluster) -> String {
    let entries = cluster.fh.sip_entries();
    let invite = entries.iter().find(|entry| entry.raw.starts_with(b"INVITE ")).expect("one");
    let invite = String::from_utf8_lossy(&invite.raw).into_owned();
    let of_it = ["INVITE ", "Via:", "Max-Forwards:", "From:", "To:", "Call-ID:", "CSeq:"];
    let lines = invite.split("\r\n").take_while(|line| !line.is_empty());
    let lines = lines.filter(|line| of_it.iter().any(|name| line.starts_with(name)));
    let head: Vec<String> = lines.map(|line| line.replace("INVITE", "CANCEL")).collect();
    format!("{}\r\nContent-Length: 0\r\n\r\n", head.join("\r\n"))
}
