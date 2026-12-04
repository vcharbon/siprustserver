//! What the caller wrote about the node is relayed as she wrote it
//! (ADR-0077 §2): alice addresses her INVITE to the node's north home, its
//! To naming that home, and the dialled leg on the south home carries that To
//! to bob, and her Request-URI too where the route keeps it. Everything the
//! stack itself writes on that leg states the south home, and the leak check
//! excuses the north address in those two places and in the From of a
//! response, which echoes bob's statement of alice's To.

use super::{ANSWER_SDP, OFFER_SDP};
use b2bua_harness::{stated, HomeRoutes};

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
