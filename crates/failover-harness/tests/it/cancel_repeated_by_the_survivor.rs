//! **A CANCEL the survivor sends again carries what its first copy carried.**
//! A line is put on every CANCEL sent toward the callee: written by the
//! rewrite point of the workers' configuration (`X-Rewritten`, ADR-0078), or
//! stated by the decision (`X-Stated`). The caller CANCELs a ringing call on
//! the primary, which answers her CANCEL and sends its own to the callee
//! carrying the line; the callee holds it unanswered. The primary dies,
//! announced (`Incident::PrimaryKilled`). The backup takes the ringing call
//! over from its record, and the callee's next provisional releases the
//! CANCEL its seed holds: that copy is the CANCEL as it left (RFC 3261
//! §17.1.2.2: a retransmission is the request it repeats).
//!
//! ```text
//!   alice ─CANCEL─▶ primary ─CANCEL (line)─▶ bob          (bob holds it)
//!   alice ◀─200──── primary
//!                   ✗ primary killed, announced ✗
//!                   SURVIVOR ◀─183─ bob
//!                   SURVIVOR ─CANCEL (line)─▶ bob         (from the record)
//!                            ◀─200, 487─ bob
//! ```
//!
//! Beyond the failover sweep: what a leg's record holds of the CANCEL it sent.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{CallDecisionEngine, HeaderUpdate, NewCallResponse, ScriptedDecisionEngine};
use b2bua::rewrite::{Edit, Outbound, Rewrite};
use call::features::{KindStatement, StatedHeaders};
use call::message_kind::{Face, MessageKind, RequestKind};
use call::LimiterEntry;
use failover_harness::cluster::{Cluster, ClusterRecipe, TRUNK};
use failover_harness::sweep::{ALICE, BOB};
use failover_harness::{assert_call_fully_over, Incident};
use sip_message::header::HeaderName;
use sip_message::parser::custom::CustomParser;
use sip_message::{Method, SipMessage, SipParser, SipRequest};

use crate::call_terminate_on_backup::{ANSWER, OFFER};

/// The header the rewrite point writes on every CANCEL toward the callee.
const REWRITTEN: &str = "X-Rewritten";

/// The header the decision states on every CANCEL toward the callee.
const STATED: &str = "X-Stated";

/// `X-Rewritten: cancel` on every CANCEL toward an originated leg.
fn rewriting_cancel(out: &Outbound<'_>) -> Rewrite {
    let cancel = out.sent.method == "CANCEL" && out.sent.status.is_none();
    if !cancel || out.face != Face::Originated {
        return Rewrite::default();
    }
    Rewrite { edits: vec![Edit::set(REWRITTEN, vec!["cancel".into()])], notes: Vec::new() }
}

/// Every call routed to `dest` stating `X-Stated: cancel` on every CANCEL
/// toward an originated leg, holding one set of [`TRUNK`].
fn stating_cancel(dest: SocketAddr) -> Arc<dyn CallDecisionEngine> {
    Arc::new(
        ScriptedDecisionEngine::builder()
            .fallback(move |_| {
                let mut r = route_to(&dest.ip().to_string(), dest.port());
                r.call_limiter = vec![LimiterEntry { id: TRUNK.into(), limit: 8 }];
                r.features.stated_headers = Some(StatedHeaders {
                    by_kind: vec![KindStatement {
                        kind: MessageKind::Request(RequestKind::Method("CANCEL".into())),
                        toward: Some(Face::Originated),
                        headers: [(STATED.to_string(), HeaderUpdate::line("cancel"))].into(),
                    }],
                    ..StatedHeaders::default()
                });
                NewCallResponse::Route(r)
            })
            .build(),
    )
}

fn lines(req: &SipRequest, name: &str) -> Vec<String> {
    req.raw(HeaderName::from(name)).map(str::to_string).collect()
}

/// Every CANCEL the recorded wire put toward `to`, in order.
fn cancels_toward(cluster: &Cluster, to: SocketAddr) -> Vec<SipRequest> {
    let parser = CustomParser::new();
    cluster
        .fh
        .sip_entries()
        .into_iter()
        .filter(|e| e.to == to)
        .filter_map(|e| match parser.parse(&e.raw) {
            Ok(SipMessage::Request(r)) if *r.method() == Method::Cancel => Some(r),
            _ => None,
        })
        .collect()
}

/// The scenario under `recipe`: every copy of the CANCEL bob receives, the
/// primary's and the survivor's, carries `header` as the one line `cancel`.
async fn the_survivors_copy_carries(name: &str, recipe: ClusterRecipe, header: &str) {
    let mut cluster = Cluster::start(name, &recipe).await;
    let alice = cluster.fh.agent("alice", ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    let placement = cluster.place_next_call(&alice, "b1");
    let mut call = alice.invite(&bob).with_sdp(OFFER).through(cluster.proxy.addr()).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    cluster.fh.advance(Duration::from_millis(500)).await;
    let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;

    let mut cancel = call.cancel().await;
    let mut callee_cancel = bob.receive("CANCEL").await;
    assert_eq!(lines(callee_cancel.request(), header), ["cancel"], "the primary's CANCEL");
    cancel.expect(200).await;
    cluster.fh.advance(Duration::from_millis(500)).await;

    cluster.fh.strike(Incident::PrimaryKilled);
    cluster.kill(&placement.primary, &placement.backup);
    cluster.fh.advance(Duration::from_millis(300)).await;
    uas.respond(183, "Session Progress").await;
    cluster.fh.advance(Duration::from_secs(4)).await;
    let copies = cancels_toward(&cluster, bob.addr());
    assert!(copies.len() >= 2, "the survivor sent the CANCEL again: {} copies", copies.len());
    for copy in &copies {
        assert_eq!(lines(copy, header), ["cancel"], "every copy of the CANCEL bob receives");
    }

    callee_cancel.respond(200, "OK").await;
    uas.respond(487, "Request Terminated").await;
    call.expect(487).await;
    bob.receive("ACK").await;
    let drained = cluster.fh.settle_terminal(async || cluster.is_clear_of(&call_ref).await).await;
    assert!(drained, "the cluster forgets the call");
    cluster.fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    assert_call_fully_over(&cluster.nodes(), &call_ref, &cluster.limiter).await;
    cluster.fh.assert_sip_rfc_clean(name);
    cluster.fh.tear_down().await;
}

#[tokio::test(start_paused = true)]
async fn the_survivors_copy_of_a_rewritten_cancel_carries_the_rewrite() {
    let mut recipe = ClusterRecipe::routing_to(BOB.parse().unwrap());
    recipe.tune = Arc::new(|c| c.outbound_rewrite = Some(rewriting_cancel));
    the_survivors_copy_carries("rewritten-cancel-repeated-by-the-survivor", recipe, REWRITTEN)
        .await;
}

#[tokio::test(start_paused = true)]
async fn the_survivors_copy_of_a_stated_cancel_carries_the_statement() {
    let recipe = ClusterRecipe::deciding(|_| stating_cancel(BOB.parse().unwrap()));
    the_survivors_copy_carries("stated-cancel-repeated-by-the-survivor", recipe, STATED).await;
}

/// How long the callee rings before the stack CANCELs him on its own account.
const RING_MS: i64 = 2_000;

/// The CANCEL the stack sends on its own account, the callee's ring deadline
/// (`no_answer_ms`) passed, is held in the same image: the callee holds the
/// primary's, the primary dies, and every copy the survivor sends carries the
/// point's line; the caller's INVITE ends `480` once the callee's `487` comes.
#[tokio::test(start_paused = true)]
async fn the_survivors_copy_of_the_stacks_own_cancel_carries_the_rewrite() {
    let name = "own-cancel-repeated-by-the-survivor";
    let mut recipe = ClusterRecipe::deciding(|_| {
        let dest: SocketAddr = BOB.parse().unwrap();
        Arc::new(
            ScriptedDecisionEngine::builder()
                .fallback(move |_| {
                    let mut r = route_to(&dest.ip().to_string(), dest.port());
                    r.call_limiter = vec![LimiterEntry { id: TRUNK.into(), limit: 8 }];
                    r.no_answer_ms = Some(RING_MS);
                    NewCallResponse::Route(r)
                })
                .build(),
        ) as Arc<dyn CallDecisionEngine>
    });
    recipe.tune = Arc::new(|c| c.outbound_rewrite = Some(rewriting_cancel));
    let mut cluster = Cluster::start(name, &recipe).await;
    let alice = cluster.fh.agent("alice", ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    let placement = cluster.place_next_call(&alice, "b1");
    let mut call = alice.invite(&bob).with_sdp(OFFER).through(cluster.proxy.addr()).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;
    cluster.fh.advance(Duration::from_millis(RING_MS as u64 + 100)).await;
    let mut callee_cancel = bob.receive("CANCEL").await;
    assert_eq!(lines(callee_cancel.request(), REWRITTEN), ["cancel"], "the primary's CANCEL");
    cluster.fh.advance(Duration::from_millis(500)).await;

    cluster.fh.strike(Incident::PrimaryKilled);
    cluster.kill(&placement.primary, &placement.backup);
    cluster.fh.advance(Duration::from_millis(300)).await;
    uas.respond(183, "Session Progress").await;
    cluster.fh.advance(Duration::from_secs(4)).await;
    let copies = cancels_toward(&cluster, bob.addr());
    assert!(copies.len() >= 2, "the survivor sent the CANCEL again: {} copies", copies.len());
    for copy in &copies {
        assert_eq!(lines(copy, REWRITTEN), ["cancel"], "every copy of the CANCEL bob receives");
    }

    callee_cancel.respond(200, "OK").await;
    uas.respond(487, "Request Terminated").await;
    bob.receive_absorbing("ACK", &["CANCEL"]).await;
    call.expect(480).await;
    cluster.node(&placement.backup).simulate_peer_removed(&placement.primary);
    let drained = cluster.fh.settle_terminal(async || cluster.is_clear_of(&call_ref).await).await;
    assert!(drained, "the cluster forgets the call");
    cluster.fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    assert_call_fully_over(&cluster.nodes(), &call_ref, &cluster.limiter).await;
    cluster.fh.assert_sip_rfc_clean(name);
    cluster.fh.tear_down().await;
}

/// The scenario on an answered call under `recipe`: the caller's re-INVITE
/// rings at the callee, she CANCELs it, the primary relays her CANCEL
/// (ADR-0065) and dies with the callee holding it; the callee's next
/// provisional releases the survivor's copy. Every copy carries `header` as
/// the one line `cancel`; the re-INVITE ends 487 and the caller hangs up.
async fn the_survivors_copy_of_a_reinvites_cancel_carries(
    name: &str,
    recipe: ClusterRecipe,
    header: &str,
) {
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

    let mut reinvite = dialog.reinvite(None).await;
    let mut at_bob = bob.receive("INVITE").await;
    at_bob.respond(180, "Ringing").await;
    reinvite.expect(180).await;
    cluster.fh.advance(Duration::from_millis(300)).await;
    let mut cancel = reinvite.cancel().await;
    let mut callee_cancel = bob.receive("CANCEL").await;
    assert_eq!(lines(callee_cancel.request(), header), ["cancel"], "the primary's CANCEL");
    cancel.expect(200).await;
    cluster.fh.advance(Duration::from_millis(500)).await;

    cluster.fh.strike(Incident::PrimaryKilled);
    cluster.kill(&placement.primary, &placement.backup);
    cluster.fh.advance(Duration::from_millis(300)).await;
    at_bob.respond(183, "Session Progress").await;
    cluster.fh.advance(Duration::from_secs(4)).await;
    let copies = cancels_toward(&cluster, bob.addr());
    assert!(copies.len() >= 2, "the survivor sent the CANCEL again: {} copies", copies.len());
    for copy in &copies {
        assert_eq!(lines(copy, header), ["cancel"], "every copy of the CANCEL bob receives");
    }

    callee_cancel.respond(200, "OK").await;
    at_bob.respond(487, "Request Terminated").await;
    bob.receive_absorbing("ACK", &["INVITE", "CANCEL"]).await;
    reinvite.expect(183).await;
    reinvite.expect(487).await;
    let mut bye = dialog.bye().await;
    bob.receive_tolerating("BYE", &["OPTIONS", "CANCEL"]).await.respond(200, "OK").await;
    bye.expect_tolerating(200, &["OPTIONS"]).await;
    cluster.node(&placement.backup).simulate_peer_removed(&placement.primary);
    let drained = cluster.fh.settle_terminal(async || cluster.is_clear_of(&call_ref).await).await;
    assert!(drained, "the cluster forgets the call");
    cluster.fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    assert_call_fully_over(&cluster.nodes(), &call_ref, &cluster.limiter).await;
    cluster.fh.assert_sip_rfc_clean(name);
    cluster.fh.tear_down().await;
}

#[tokio::test(start_paused = true)]
async fn the_survivors_copy_of_a_reinvites_rewritten_cancel_carries_the_rewrite() {
    let mut recipe = ClusterRecipe::routing_to(BOB.parse().unwrap());
    recipe.tune = Arc::new(|c| c.outbound_rewrite = Some(rewriting_cancel));
    let name = "reinvite-rewritten-cancel-repeated-by-the-survivor";
    the_survivors_copy_of_a_reinvites_cancel_carries(name, recipe, REWRITTEN).await;
}

#[tokio::test(start_paused = true)]
async fn the_survivors_copy_of_a_reinvites_stated_cancel_carries_the_statement() {
    let recipe = ClusterRecipe::deciding(|_| stating_cancel(BOB.parse().unwrap()));
    let name = "reinvite-stated-cancel-repeated-by-the-survivor";
    the_survivors_copy_of_a_reinvites_cancel_carries(name, recipe, STATED).await;
}
