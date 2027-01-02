//! **A callee's 481 that only a lost refusal explains is not relayed.** The
//! first callee refuses the call as its primary dies, and his refusal dies with
//! it: the node that serves the call next still reads him ringing and relays
//! him the caller's UPDATE. His dialog is over, so he answers 481 (RFC 3261
//! §12.2.2). Relayed, it would have the caller BYE (§12.2.1.2) while another
//! callee is about to be dialled. Her request ends alone: an offer draws 491,
//! which she sends again later (§21.4.27), whether an UPDATE or the PRACK of his
//! reliable 183 carries it (RFC 3262 §5), an UPDATE with none 487. Her call
//! goes on with his refusal's next copy, and the second callee answers.
//!
//! ```text
//!   alice ─INVITE─▶ P ─INVITE─▶ bob ─183─▶     ✗ P is lost · bob ─486─▶ ✗
//!   alice ─UPDATE─▶ S ─UPDATE─▶ bob ─481─▶ S ─491─▶ alice
//!   bob ─486─▶ S ─INVITE─▶ bob2 ─200─▶ S ─200─▶ alice      one CDR
//! ```
//!
//! S is the backup, or the primary restarted in place, which took the call
//! back with nothing its backup wrote. With no worker lost the same 481 is
//! the callee's own, and is relayed.
//!
//! The timing axes: the refusal leaves while the proxy still routes to the
//! dead primary; the UPDATE leaves once the call has a node again; his
//! refusal's next copy comes after that answer. No verdict here depends on
//! in-order draining.
//!
//! Beyond the failover sweep: a final of a callee lost with the primary.

use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{CallTreatment, NewCallResponse, ScriptedDecisionEngine};
use b2bua::repl::SyncLevel;
use failover_harness::cluster::{Cluster, ClusterRecipe};
use failover_harness::sweep::{ALICE, BOB, BOB2};
use failover_harness::{assert_call_fully_over, WorkerHealth};
use scenario_harness::{ClientInvite, ServerTxn};
use sip_message::generators::InDialogMethod;
use sip_message::header::RSeq;
use sip_message::SipResponse;

use crate::call_terminate_on_backup::{ANSWER, OFFER};

const PRIMARY: &str = "b1";
/// The caller's second offer.
const SECOND_OFFER: &str = "v=0\r\no=alice 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\na=sendonly\r\n";
/// A turn is replicated, and its messages left, this long after it.
const WRITTEN: Duration = Duration::from_millis(300);
/// RFC 3261 T1, when a final with no ACK goes again (§17.2.1).
const T1: Duration = Duration::from_millis(500);

/// Who serves the call as the caller's UPDATE reaches it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Server {
    /// Its primary, never lost.
    Primary,
    /// Its backup, the primary lost.
    Backup,
    /// Its primary, restarted in place.
    Restarted,
}

/// The caller's request bob denies.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Denied {
    /// An UPDATE with an offer, bob's reliable 183 having answered her first
    /// (RFC 3311 §5.1).
    OfferUpdate,
    /// The PRACK of that 183, a second offer in it (RFC 3262 §5).
    OfferPrack,
    /// An UPDATE with no body.
    BareUpdate,
}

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

/// The caller's `request`, which bob answers 481, draws `status` from `server`,
/// and her call is answered by bob2 once bob's refusal is heard.
async fn her_request_draws(name: &str, server: Server, request: Denied, status: u16) {
    let mut cluster = Cluster::start_at(name, &rerouting_on_refusal(), SyncLevel::Applied).await;
    let alice = cluster.fh.agent("alice", ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    let bob2 = cluster.fh.agent("bob2", BOB2).await;
    cluster.place_next_call(&alice, PRIMARY);

    let invite = alice.invite(&bob).with_sdp(OFFER).with_header("Supported", "100rel");
    let mut call = invite.through(cluster.proxy.addr()).send().await;
    let mut refusing = bob.receive("INVITE").await;
    let (bobs_tag, rack) = if request == Denied::BareUpdate {
        refusing.respond(180, "Ringing").await;
        (shown_tag(&call.expect(180).await), String::new())
    } else {
        early_answer(&mut call, &mut refusing).await
    };
    if request == Denied::OfferUpdate {
        let prack = call.send_request(InDialogMethod::Prack).with_to_tag(&bobs_tag);
        let mut prack = prack.with_rack(&rack).send().await;
        bob.receive("PRACK").await.respond(200, "OK").await;
        prack.expect(200).await;
    }
    cluster.fh.advance(WRITTEN).await;
    let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;

    if server != Server::Primary {
        cluster.kill_unannounced(PRIMARY);
        refusing.respond(486, "Busy Here").await;
        cluster.fh.advance(Duration::from_millis(10)).await;
    }
    match server {
        Server::Primary => {}
        Server::Backup => cluster.proxy.set_health(PRIMARY, WorkerHealth::Dead),
        Server::Restarted => restart_the_primary(&mut cluster).await,
    }

    let (method, heard) = match request {
        Denied::OfferPrack => (InDialogMethod::Prack, "PRACK"),
        _ => (InDialogMethod::Update, "UPDATE"),
    };
    let asked = call.send_request(method).with_to_tag(&bobs_tag);
    let mut asked = match request {
        Denied::OfferUpdate => asked.with_sdp(SECOND_OFFER).send().await,
        Denied::OfferPrack => asked.with_rack(&rack).with_sdp(SECOND_OFFER).send().await,
        Denied::BareUpdate => asked.send().await,
    };
    let denied = "Call/Transaction Does Not Exist";
    bob.receive(heard).await.respond(481, denied).await;
    asked.expect(status).await;

    if server == Server::Primary {
        refusing.respond(486, "Busy Here").await;
    } else {
        cluster.fh.advance(T1).await;
        assert!(bob.repeat_unacked_finals().await, "his refusal goes again");
    }
    bob.receive("ACK").await;
    let mut answering = bob2.receive("INVITE").await;
    answering.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    call.ack().await;
    bob2.receive("ACK").await;
    cluster.fh.advance(WRITTEN).await;
    let mut bye = answering.dialog().bye().await;
    alice.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;

    if server == Server::Backup {
        restart_the_primary(&mut cluster).await;
    }
    let clear = cluster.fh.settle_terminal(async || cluster.is_clear_of(&call_ref).await).await;
    assert!(clear, "{name}: the cluster forgets the call");
    cluster.fh.linger_peers(&[&alice, &bob, &bob2], Duration::from_secs(3)).await;
    assert_call_fully_over(&cluster.nodes(), &call_ref, &cluster.limiter).await;
    cluster.fh.assert_sip_rfc_clean(name);
    cluster.fh.tear_down().await;
}

/// The To-tag of `response`.
fn shown_tag(response: &SipResponse) -> String {
    response.to().tag().expect("a To-tag").to_string()
}

/// bob answers the caller's offer on a reliable 183 (RFC 3262): the tag it
/// shows her and the RAck of its PRACK.
async fn early_answer(call: &mut ClientInvite, bobs: &mut ServerTxn) -> (String, String) {
    let reliable = bobs.respond(183, "Session Progress").with_header("Require", "100rel");
    reliable.with_header("RSeq", "1").with_sdp(ANSWER).await;
    let shown = call.expect(183).await;
    let rseq = shown.header::<RSeq>().expect("an RSeq").expect("it reads").value();
    (shown_tag(&shown), format!("{rseq} {} INVITE", shown.cseq().seq()))
}

/// The primary restarts in place, takes its calls back and is routed to.
async fn restart_the_primary(cluster: &mut Cluster) {
    cluster.restart_in_place(PRIMARY).await;
    let node = cluster.node(PRIMARY);
    let step = Duration::from_millis(50);
    let ready = cluster.fh.pump_until(step, Duration::from_secs(5), async || node.is_ready());
    assert!(ready.await, "the restarted primary reads ready");
    cluster.proxy.set_health(PRIMARY, WorkerHealth::Alive);
}

#[tokio::test(start_paused = true)]
async fn on_the_backup_the_denied_offer_is_to_be_sent_again() {
    her_request_draws("denied-offer-backup", Server::Backup, Denied::OfferUpdate, 491).await;
}

#[tokio::test(start_paused = true)]
async fn on_the_backup_the_denied_offer_of_a_prack_is_to_be_sent_again() {
    her_request_draws("denied-prack-backup", Server::Backup, Denied::OfferPrack, 491).await;
}

#[tokio::test(start_paused = true)]
async fn on_the_backup_a_denied_update_with_no_offer_ends_alone() {
    her_request_draws("denied-update-backup", Server::Backup, Denied::BareUpdate, 487).await;
}

#[tokio::test(start_paused = true)]
async fn on_the_restarted_primary_the_denied_offer_is_to_be_sent_again() {
    her_request_draws("denied-offer-restarted", Server::Restarted, Denied::OfferUpdate, 491).await;
}

#[tokio::test(start_paused = true)]
async fn with_no_worker_lost_the_callees_481_is_relayed() {
    for (name, request) in
        [("no-loss-offer", Denied::OfferUpdate), ("no-loss-bare", Denied::BareUpdate)]
    {
        her_request_draws(name, Server::Primary, request, 481).await;
    }
}
