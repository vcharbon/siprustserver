//! **A BYE the survivor sends again carries what its first copy carried.** The
//! decision states `X-Stated` on every BYE sent toward the callee. The caller
//! hangs up on the primary, which answers her and sends its BYE to the callee,
//! stated; the callee holds it unanswered. The primary dies, announced
//! (`Incident::PrimaryKilled`), with that BYE's write applied at the backup.
//! The backup takes the terminating call over from its record and sends the
//! BYE again from the request record's image: the copy carries the line the
//! first one did (RFC 3261 §17.1.2.2: a retransmission is the request as it
//! left).
//!
//! ```text
//!   alice ─BYE─▶ primary ─BYE (X-Stated)─▶ bob            (bob holds it)
//!   alice ◀─200─ primary
//!                ✗ primary killed, announced ✗
//!                SURVIVOR ─BYE (X-Stated)─▶ bob           (from the record)
//!                         ◀─200─ bob
//! ```
//!
//! Beyond the failover sweep: what a request record's image holds of the
//! statements stamped on its request.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{CallDecisionEngine, HeaderUpdate, NewCallResponse, ScriptedDecisionEngine};
use call::features::{KindStatement, StatedHeaders};
use call::message_kind::{Face, MessageKind, RequestKind};
use call::LimiterEntry;
use failover_harness::cluster::{Cluster, ClusterRecipe, TRUNK};
use failover_harness::sweep::{ALICE, BOB};
use failover_harness::{assert_call_fully_over, Incident};
use scenario_harness::Agent;
use sip_message::header::HeaderName;
use sip_message::parser::custom::CustomParser;
use sip_message::{Method, SipMessage, SipParser, SipRequest};

use crate::call_terminate_on_backup::{ANSWER, OFFER};

/// The header the decision states on every BYE toward the callee.
const STATED: &str = "X-Stated";

/// `X-Stated: bye` on every BYE sent toward an originated leg.
fn stated_on_bye() -> StatedHeaders {
    StatedHeaders {
        by_kind: vec![KindStatement {
            kind: MessageKind::Request(RequestKind::Method("BYE".into())),
            toward: Some(Face::Originated),
            headers: [(STATED.to_string(), HeaderUpdate::line("bye"))].into(),
        }],
        ..StatedHeaders::default()
    }
}

/// Every call routed to `dest` stating [`stated_on_bye`], holding one set of
/// [`TRUNK`].
fn stating_route_to(dest: SocketAddr) -> Arc<dyn CallDecisionEngine> {
    Arc::new(
        ScriptedDecisionEngine::builder()
            .fallback(move |_| {
                let mut r = route_to(&dest.ip().to_string(), dest.port());
                r.call_limiter = vec![LimiterEntry { id: TRUNK.into(), limit: 8 }];
                r.features.stated_headers = Some(stated_on_bye());
                NewCallResponse::Route(r)
            })
            .build(),
    )
}

fn stated(req: &SipRequest) -> Vec<String> {
    req.raw(HeaderName::from(STATED)).map(str::to_string).collect()
}

/// Every BYE the recorded wire put toward `to`, in order.
fn byes_toward(cluster: &Cluster, to: SocketAddr) -> Vec<SipRequest> {
    let parser = CustomParser::new();
    cluster
        .fh
        .sip_entries()
        .into_iter()
        .filter(|e| e.to == to)
        .filter_map(|e| match parser.parse(&e.raw) {
            Ok(SipMessage::Request(r)) if *r.method() == Method::Bye => Some(r),
            _ => None,
        })
        .collect()
}

/// Alice calls bob through the proxy; the call is established and replicated.
async fn established(cluster: &Cluster, alice: &Agent, bob: &Agent) -> scenario_harness::Dialog {
    let mut call = alice.invite(bob).with_sdp(OFFER).through(cluster.proxy.addr()).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let dialog = call.ack().await;
    bob.receive("ACK").await;
    cluster.fh.advance(Duration::from_millis(500)).await;
    dialog
}

#[tokio::test(start_paused = true)]
async fn the_survivors_copy_of_a_stated_bye_carries_the_statement() {
    let name = "stated-bye-repeated-by-the-survivor";
    let recipe = ClusterRecipe::deciding(|_| stating_route_to(BOB.parse().unwrap()));
    let mut cluster = Cluster::start(name, &recipe).await;
    let alice = cluster.fh.agent("alice", ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    let placement = cluster.place_next_call(&alice, "b1");
    let mut dialog = established(&cluster, &alice, &bob).await;
    let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;

    let mut bye = dialog.bye().await;
    let mut callee_bye = bob.receive("BYE").await;
    assert_eq!(stated(callee_bye.request()), ["bye"], "the primary's BYE is stated");
    bye.expect(200).await;

    cluster.fh.strike(Incident::PrimaryKilled);
    cluster.kill(&placement.primary, &placement.backup);
    cluster.fh.advance(Duration::from_secs(2)).await;
    let copies = byes_toward(&cluster, bob.addr());
    assert!(copies.len() >= 2, "the survivor sent the BYE again: {} copies", copies.len());
    for copy in &copies {
        assert_eq!(stated(copy), ["bye"], "every copy of the BYE bob receives is stated");
    }
    callee_bye.respond(200, "OK").await;

    let drained = cluster.fh.settle_terminal(async || cluster.is_clear_of(&call_ref).await).await;
    assert!(drained, "the cluster forgets the call");
    cluster.fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    assert_call_fully_over(&cluster.nodes(), &call_ref, &cluster.limiter).await;
    cluster.fh.assert_sip_rfc_clean(name);
}
