//! Answers the TU composes after the transaction they answer left: a
//! response no transaction of its own holds is held to a tag only by a
//! transaction, or a tag remembered, of the home it leaves from. In each
//! scenario the other network's CANCEL states the identity of the peer's
//! INVITE on the first home, as in `homes::boundary`, and the TU answers it
//! 481 under its own tag.

use scenario_harness::WaiverScope;
use sip_message::generators::{generate_response, GenerateResponseOpts};
use sip_message::SipMessage;
use sip_txn::{HomeId, ServerTxnKey};

use super::*;
use crate::common::{addr, elapse_ms};

/// The one CANCEL handed up among the events, on the first home.
fn stray_on_first(node: &mut Node) -> SipRequest {
    match node.handed_up().as_slice() {
        [(home, SipMessage::Request(req))] if req.method() == "CANCEL" => {
            assert_eq!(*home, HomeId::FIRST, "handed up with the home it arrived on");
            req.clone()
        }
        other => panic!("one CANCEL handed up: {other:?}"),
    }
}

/// The TU's 481 to `cancel` under its own To-tag `stray`.
fn no_such_transaction(cancel: &SipRequest) -> SipResponse {
    let opts = GenerateResponseOpts { to_tag: Some("stray".to_string()), ..Default::default() };
    generate_response(cancel, 481, "Call/Transaction Does Not Exist", &opts).expect("a 481")
}

/// The other party has the 481 from the first home under the TU's tag.
fn assert_481_under_the_tus_tag(out: &[(SocketAddr, SipMessage)]) {
    assert_eq!(wire_of(out), ["481 CANCEL"]);
    assert_all_from(FIRST, out);
    assert_eq!(response_of(out, 481).to().tag(), Some("stray"), "never the peer's dialog's tag");
}

#[tokio::test(start_paused = true)]
async fn a_late_481_on_the_first_home_takes_no_tag_of_the_second_homes_invite() {
    let mut node = Node::spawn_resending("homes-late-481", config()).await;
    let call = ("z9hG4bK-in-late-481", "in-late-481@198.51.100.10");
    node.send(SECOND, &peer_request("INVITE", SECOND, call, None)).await;
    elapse_ms(20).await;
    node.request_on_second();
    node.txn.send_response(node_response(180, "Ringing", call), addr(PEER)).await.unwrap();
    elapse_ms(20).await;
    assert_eq!(wire_of(&node.received()), ["180 INVITE"]);

    node.send_as_other(FIRST, &peer_request("CANCEL", SECOND, call, None)).await;
    elapse_ms(20).await;
    let stray = stray_on_first(&mut node);
    let key = ServerTxnKey::of(&stray).expect("the CANCEL's key");
    let from_tag = stray.from().tag().expect("a From-tag").to_string();
    node.txn.forget_unanswered(&key, stray.call_id().as_str(), &from_tag);
    elapse_ms(20).await;
    assert_eq!(node.txn.metrics().active_transactions(), 1, "the stray's transaction left");

    node.txn.send_response(no_such_transaction(&stray), addr(OTHER)).await.unwrap();
    elapse_ms(20).await;
    assert_481_under_the_tus_tag(&node.other_received());

    node.txn.send_response(node_response(486, "Busy Here", call), addr(PEER)).await.unwrap();
    elapse_ms(20).await;
    let out = node.received();
    assert_eq!(wire_of(&out), ["486 INVITE"]);
    assert_all_from_second(&out);
    node.send(SECOND, &peer_request("ACK", SECOND, call, Some("node"))).await;
    elapse_ms(2_000).await;
    assert!(node.received().is_empty(), "the ACK ends Timer G");
    node.finish().await;
}

/// A CANCEL stating the peer's INVITE arrives on the second home after the
/// INVITE's transaction left: the TU's stateless 481 to it there, handed over
/// with no To-tag, takes the tag that home remembers of the INVITE (RFC 3261
/// §9.2).
#[tokio::test(start_paused = true)]
async fn a_stateless_481_on_the_second_home_takes_the_tag_it_remembers() {
    let mut node = Node::spawn("homes-stateless-remembered-tag").await;
    let why = "the peer cancels an INVITE it saw refused: the late CANCEL under test";
    node.harness.waive(WaiverScope::rule("no-cancel-after-final", why).on_party("peer"));
    let call = ("z9hG4bK-in-stateless-tag", "in-stateless-tag@198.51.100.10");
    node.send(SECOND, &peer_request("INVITE", SECOND, call, None)).await;
    elapse_ms(20).await;
    node.request_on_second();
    node.txn.send_response(node_response(180, "Ringing", call), addr(PEER)).await.unwrap();
    node.txn.send_response(node_response(486, "Busy Here", call), addr(PEER)).await.unwrap();
    elapse_ms(20).await;
    node.send(SECOND, &peer_request("ACK", SECOND, call, Some("node"))).await;
    elapse_ms(6_000).await;
    assert_eq!(wire_of(&node.received()), ["180 INVITE", "486 INVITE"]);
    assert_eq!(node.txn.metrics().active_transactions(), 0, "Timer I ended the INVITE's");

    node.send(SECOND, &peer_request("CANCEL", SECOND, call, None)).await;
    elapse_ms(20).await;
    let stray = match node.handed_up().as_slice() {
        [(home, SipMessage::Request(req))] if *home == ON_SECOND && req.method() == "CANCEL" => {
            req.clone()
        }
        other => panic!("one CANCEL handed up on the second home: {other:?}"),
    };
    let untagged =
        generate_response(&stray, 481, "Call/Transaction Does Not Exist", &Default::default())
            .expect("a 481");
    node.txn.send_stateless_response(untagged, addr(PEER)).await.unwrap();
    elapse_ms(20).await;
    let out = node.received();
    assert_eq!(wire_of(&out), ["481 CANCEL"]);
    assert_all_from_second(&out);
    assert_eq!(response_of(&out, 481).to().tag(), Some("node"), "the INVITE's tag");
    node.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_tag_remembered_on_the_second_home_binds_no_answer_on_the_first() {
    let mut node = Node::spawn("homes-remembered-tag").await;
    let call = ("z9hG4bK-in-remembered", "in-remembered@198.51.100.10");
    node.send(SECOND, &peer_request("INVITE", SECOND, call, None)).await;
    elapse_ms(20).await;
    node.request_on_second();
    node.txn.send_response(node_response(486, "Busy Here", call), addr(PEER)).await.unwrap();
    elapse_ms(20).await;
    node.send(SECOND, &peer_request("ACK", SECOND, call, Some("node"))).await;
    elapse_ms(6_000).await;
    assert_eq!(wire_of(&node.received()), ["486 INVITE"]);
    assert_eq!(node.txn.metrics().active_transactions(), 0, "Timer I ended the INVITE's");

    node.send_as_other(FIRST, &peer_request("CANCEL", SECOND, call, None)).await;
    elapse_ms(20).await;
    let stray = stray_on_first(&mut node);
    node.txn.send_response(no_such_transaction(&stray), addr(OTHER)).await.unwrap();
    elapse_ms(20).await;
    assert_481_under_the_tus_tag(&node.other_received());
    assert!(node.received().is_empty());
    node.finish().await;
}
