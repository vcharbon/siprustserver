//! What a party wrote is the party's, and crosses as written (ADR-0077 §2):
//! a home's address a caller wrote in her To, her From, an asserted
//! identity or a diversion, her Request-URI a route keeps, a callee's
//! asserted identity in his answer, a Refer-To URI that becomes a transfer
//! target's Request-URI, each reaches the other network as written.
//! Everything the stack itself writes on each leg states that leg's home, and
//! the leak check excuses another home's address only on a line a party of
//! the call sent the node, by its provenance.

use super::{ANSWER_SDP, OFFER_SDP};
use b2bua_harness::{stated, stated_by_response, HomeRoutes};
use scenario_harness::Invite;

use super::{via_at, TwoHomes, HOME_NORTH, HOME_SOUTH, NORTH, SOUTH};

/// alice calls `1555` at the north home, the route dialling bob on the south
/// home, keeping her Request-URI when `keep_ruri`; bob answers and hangs up,
/// his BYE's From her To and the node's 200 echoing it, when `bob_hangs_up`,
/// else alice does. What bob's INVITE stated: its Request-URI and its To.
async fn addressed_to_the_node(
    name: &str,
    keep_ruri: bool,
    bob_hangs_up: bool,
) -> (String, String) {
    let run = TwoHomes::start(name, |p| {
        let routes = HomeRoutes::new(NORTH).route(NORTH, p.bob, SOUTH);
        if keep_ruri {
            routes.keeping_ruri()
        } else {
            routes
        }
    })
    .await;
    let (alice, bob) = (&run.alice, &run.bob);
    let node = format!("sip:1555@{HOME_NORTH}");
    let invite = alice.invite(bob).to(node.clone()).ruri(node).with_sdp(OFFER_SDP);
    let mut call = invite.through(run.sut.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    let at_bob = uas.request().clone();
    assert_eq!(via_at(at_bob.top_via()), HOME_SOUTH, "the stack's Via names the south home");
    let contact = stated(&at_bob, "Contact").expect("a Contact");
    assert!(contact.contains(HOME_SOUTH), "the stack's Contact names the south home: {contact}");
    uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    if bob_hangs_up {
        let mut bye = uas.dialog().bye().await;
        alice.receive("BYE").await.respond(200, "OK").await;
        bye.expect(200).await;
    } else {
        let mut bye = dialog.bye().await;
        bob.receive("BYE").await.respond(200, "OK").await;
        bye.expect(200).await;
    }
    run.finish().await;
    (at_bob.request_uri().to_string(), stated(&at_bob, "To").expect("a To"))
}

/// The route names bob's own Request-URI: only alice's To reaches bob
/// naming the north home, and bob's hang-up states it back.
#[tokio::test(start_paused = true)]
async fn the_callers_to_naming_the_node_is_relayed_as_written() {
    let (ruri, to) = addressed_to_the_node("two-homes-caller-text-to", false, true).await;
    assert_eq!(to, format!("<sip:1555@{HOME_NORTH}>"), "alice's To, as she wrote it");
    assert!(!ruri.contains(HOME_NORTH), "the route's Request-URI: {ruri}");
}

/// The route keeps alice's Request-URI: it reaches bob as she wrote it,
/// beside her To.
#[tokio::test(start_paused = true)]
async fn the_callers_request_uri_a_route_keeps_is_relayed_as_written() {
    let (ruri, to) = addressed_to_the_node("two-homes-caller-text-ruri", true, false).await;
    assert_eq!(ruri, format!("sip:1555@{HOME_NORTH}"), "alice's Request-URI, as she wrote it");
    assert_eq!(to, format!("<sip:1555@{HOME_NORTH}>"), "alice's To, as she wrote it");
}

/// alice calls bob, dialled on the south home, her INVITE shaped by `shape`;
/// bob answers, his 200 carrying `answer_header` when one is given; alice
/// hangs up. bob's INVITE and alice's 200, as each reached its party.
async fn written_by_a_party(
    name: &str,
    shape: impl FnOnce(Invite<'_>) -> Invite<'_>,
    answer_header: Option<(&str, &str)>,
) -> (sip_message::SipRequest, sip_message::SipResponse) {
    let run = TwoHomes::start(name, |p| HomeRoutes::new(NORTH).route(NORTH, p.bob, SOUTH)).await;
    let (alice, bob) = (&run.alice, &run.bob);
    let mut call = shape(alice.invite(bob).with_sdp(OFFER_SDP)).through(run.sut.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    let at_bob = uas.request().clone();
    let answer = uas.respond(200, "OK").with_sdp(ANSWER_SDP);
    match answer_header {
        Some((header, value)) => answer.with_header(header, value).await,
        None => answer.await,
    };
    let at_alice = call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    run.finish().await;
    (at_bob, at_alice)
}

/// alice's From names the north home: it reaches bob as she wrote it.
#[tokio::test(start_paused = true)]
async fn a_callers_from_naming_the_node_is_relayed_as_written() {
    let from = format!("sip:5552000@{HOME_NORTH}");
    let name = "two-homes-party-text-from";
    let (at_bob, _) = written_by_a_party(name, |invite| invite.from(from.clone()), None).await;
    let relayed = stated(&at_bob, "From").expect("a From");
    assert!(relayed.starts_with(&format!("<{from}>")), "alice's From, as she wrote it: {relayed}");
}

/// alice's asserted identity names the north home: it reaches bob as she
/// wrote it (RFC 3325 §9.1).
#[tokio::test(start_paused = true)]
async fn a_callers_asserted_identity_naming_the_node_is_relayed_as_written() {
    let pai = format!("<sip:5552000@{HOME_NORTH}>");
    let (at_bob, _) = written_by_a_party(
        "two-homes-party-text-pai",
        |invite| invite.with_header("P-Asserted-Identity", &pai),
        None,
    )
    .await;
    assert_eq!(stated(&at_bob, "P-Asserted-Identity"), Some(pai.clone()), "as she wrote it");
}

/// alice's diversion names the north home: it reaches bob as she wrote it
/// (RFC 5806 §3).
#[tokio::test(start_paused = true)]
async fn a_callers_diversion_naming_the_node_is_relayed_as_written() {
    let diversion = format!("<sip:1555@{HOME_NORTH}>;reason=unconditional");
    let (at_bob, _) = written_by_a_party(
        "two-homes-party-text-diversion",
        |invite| invite.with_header("Diversion", &diversion),
        None,
    )
    .await;
    assert_eq!(stated(&at_bob, "Diversion"), Some(diversion.clone()), "as she wrote it");
}

/// bob's answer asserts his identity at the south home: it reaches alice, on
/// the north network, as he wrote it.
#[tokio::test(start_paused = true)]
async fn a_callees_asserted_identity_naming_the_node_reaches_the_caller_as_written() {
    let pai = format!("<sip:1555@{HOME_SOUTH}>");
    let answer = Some(("P-Asserted-Identity", pai.as_str()));
    let (_, at_alice) = written_by_a_party("two-homes-party-text-callee", |i| i, answer).await;
    assert_eq!(stated_by_response(&at_alice, "P-Asserted-Identity"), Some(pai.clone()));
}
