//! Server transactions on the second home: everything they send leaves from
//! it, and a request the parser refuses there is answered from it.

use scenario_harness::WaiverScope;
use sip_message::HeaderName;
use sip_net_testkit::SimulatedSignalingNetwork;

use super::*;
use crate::common::{addr, elapse_ms};

#[tokio::test(start_paused = true)]
async fn an_invite_on_the_second_home_is_answered_and_retransmitted_from_it() {
    let mut node = Node::spawn_resending("homes-server-invite", config()).await;
    let call = ("z9hG4bK-in-final", "in-final@198.51.100.10");
    node.send(SECOND, &peer_request("INVITE", SECOND, call, None)).await;
    elapse_ms(250).await;
    let invite = node.request_on_second();
    assert_eq!(invite.call_id().as_str(), call.1);

    node.txn.send_response(node_response(180, "Ringing", call), addr(PEER)).await.unwrap();
    node.txn.send_response(node_response(486, "Busy Here", call), addr(PEER)).await.unwrap();
    elapse_ms(1_600).await;
    let out = node.received();
    assert_eq!(
        wire_of(&out),
        ["100 INVITE", "180 INVITE", "486 INVITE", "486 INVITE", "486 INVITE"],
        "the layer's 100, the TU's 180 and 486, and Timer G's two copies of the 486"
    );
    assert_all_from_second(&out);

    node.send(SECOND, &peer_request("ACK", SECOND, call, Some("node"))).await;
    elapse_ms(2_000).await;
    assert!(node.received().is_empty(), "the ACK ends Timer G");
    node.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_cancel_on_the_second_home_is_answered_200_and_487_from_it() {
    let mut node = Node::spawn_resending("homes-server-cancel", config()).await;
    let call = ("z9hG4bK-in-cancel", "in-cancel@198.51.100.10");
    node.send(SECOND, &peer_request("INVITE", SECOND, call, None)).await;
    elapse_ms(50).await;
    node.request_on_second();
    node.txn.send_response(node_response(180, "Ringing", call), addr(PEER)).await.unwrap();
    elapse_ms(50).await;

    node.send(SECOND, &peer_request("CANCEL", SECOND, call, None)).await;
    elapse_ms(50).await;
    let _ = node.handed_up();
    elapse_ms(600).await;
    let out = node.received();
    assert_eq!(
        wire_of(&out),
        ["180 INVITE", "200 CANCEL", "487 INVITE", "487 INVITE"],
        "the 180, the CANCEL's 200, the 487 and Timer G's copy of it"
    );
    assert_all_from_second(&out);

    let to_tag = response_of(&out, 487).to().tag().map(str::to_string);
    node.send(SECOND, &peer_request("ACK", SECOND, call, to_tag.as_deref())).await;
    elapse_ms(2_000).await;
    assert!(node.received().is_empty(), "the ACK ends Timer G");
    node.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_stateless_answer_to_an_invite_on_the_second_home_leaves_from_it() {
    let mut node = Node::spawn("homes-stateless-answer").await;
    let call = ("z9hG4bK-in-stateless", "in-stateless@198.51.100.10");
    node.send(SECOND, &peer_request("INVITE", SECOND, call, None)).await;
    elapse_ms(20).await;
    node.request_on_second();

    let busy = node_response(486, "Busy Here", call);
    node.txn.send_stateless_response(busy, addr(PEER)).await.unwrap();
    elapse_ms(20).await;
    let out = node.received();
    assert_eq!(wire_of(&out), ["486 INVITE"], "named no home, it leaves from the request's");
    assert_all_from_second(&out);

    node.send(SECOND, &peer_request("ACK", SECOND, call, Some("node"))).await;
    elapse_ms(50).await;
    let _ = node.handed_up();
    assert!(node.received().is_empty());
    node.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_malformed_request_on_the_second_home_is_refused_from_it_naming_it() {
    let mut node = Node::spawn("homes-parse-refusal").await;
    node.harness.waive(
        WaiverScope::rule("max-forwards", "the malformed INVITE is the request refused")
            .on_party("peer"),
    );
    let call = ("z9hG4bK-in-malformed", "in-malformed@198.51.100.10");
    let malformed =
        peer_request("INVITE", SECOND, call, None).replace("Max-Forwards: 70", "Max-Forwards: abc");
    node.send(SECOND, &malformed).await;
    elapse_ms(50).await;
    let out = node.received();
    assert_eq!(wire_of(&out), ["400 INVITE"]);
    assert_all_from_second(&out);
    let refusal = response_of(&out, 400);
    let warning: Vec<_> = refusal.raw_text(HeaderName::Warning).collect();
    assert!(
        warning.len() == 1 && warning[0].as_str().starts_with("399 second.example.com "),
        "the warn-agent is the second home's advertised name (RFC 3261 §20.43): {warning:?}"
    );
    assert!(node.handed_up().is_empty());

    let to_tag = refusal.to().tag().map(str::to_string);
    node.send(SECOND, &peer_request("ACK", SECOND, call, to_tag.as_deref())).await;
    elapse_ms(50).await;
    assert!(node.received().is_empty(), "the ACK to the 400 draws nothing");
    node.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_copy_of_an_invite_on_its_home_draws_the_last_provisional_from_it() {
    let mut node = Node::spawn("homes-copy-on-its-home").await;
    let call = ("z9hG4bK-in-own-copy", "in-own-copy@198.51.100.10");
    node.send(SECOND, &peer_request("INVITE", SECOND, call, None)).await;
    elapse_ms(50).await;
    node.request_on_second();
    node.txn.send_response(node_response(180, "Ringing", call), addr(PEER)).await.unwrap();
    elapse_ms(50).await;

    node.send(SECOND, &peer_request("INVITE", SECOND, call, None)).await;
    elapse_ms(50).await;
    assert!(node.handed_up().is_empty(), "the copy is absorbed, never handed up");
    assert_eq!(node.txn.metrics().copies_off_home(), 0);
    node.txn.send_response(node_response(486, "Busy Here", call), addr(PEER)).await.unwrap();
    elapse_ms(50).await;
    let out = node.received();
    assert_eq!(
        wire_of(&out),
        ["180 INVITE", "180 INVITE", "486 INVITE"],
        "the copy draws the 180 again (RFC 3261 §17.2.1)"
    );
    assert_all_from_second(&out);

    node.send(SECOND, &peer_request("ACK", SECOND, call, Some("node"))).await;
    elapse_ms(2_000).await;
    assert!(node.received().is_empty());
    node.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_copy_of_an_invite_on_the_other_home_is_dropped_and_draws_nothing() {
    copied_on_the_other_home(Node::spawn("homes-copy-on-other-home").await).await;
}

/// Each endpoint numbers its own peers: one that reaches two homes is no stranger
/// on the second.
#[tokio::test(start_paused = true)]
async fn a_known_peers_copy_on_the_other_home_is_dropped_as_any() {
    let net = SimulatedSignalingNetwork::new(TRANSIT);
    let harness = Harness::over_connections_of_known_peers("homes-known-peers-copy", net);
    let mut node = Node::spawn_over(harness, config(), |first| first).await;
    let first_there = ("z9hG4bK-in-other", "in-other@192.0.2.9");
    let of_other = |method, tag| party_request(OTHER, method, FIRST, first_there, tag);
    node.send_as_other(FIRST, &of_other("INVITE", None)).await;
    elapse_ms(50).await;
    assert_eq!(node.handed_up().len(), 1);
    node.txn
        .send_response(node_response_to(OTHER, 486, "Busy", first_there), addr(OTHER))
        .await
        .unwrap();
    elapse_ms(50).await;
    node.send_as_other(FIRST, &of_other("ACK", Some("node"))).await;
    elapse_ms(50).await;
    copied_on_the_other_home(node).await;
}

async fn copied_on_the_other_home(mut node: Node) {
    let call = ("z9hG4bK-in-copy", "in-copy@198.51.100.10");
    node.send(SECOND, &peer_request("INVITE", SECOND, call, None)).await;
    elapse_ms(50).await;
    node.request_on_second();
    node.txn.send_response(node_response(180, "Ringing", call), addr(PEER)).await.unwrap();
    elapse_ms(50).await;

    node.send(FIRST, &peer_request("INVITE", SECOND, call, None)).await;
    elapse_ms(50).await;
    assert!(node.handed_up().is_empty(), "the copy is dropped, never handed up");
    assert_eq!(node.txn.metrics().copies_off_home(), 1, "and counted");
    node.txn.send_response(node_response(486, "Busy Here", call), addr(PEER)).await.unwrap();
    elapse_ms(50).await;
    let out = node.received();
    assert_eq!(wire_of(&out), ["180 INVITE", "486 INVITE"], "the copy draws no 180 again");
    assert_all_from_second(&out);

    node.send(SECOND, &peer_request("ACK", SECOND, call, Some("node"))).await;
    elapse_ms(2_000).await;
    assert!(node.received().is_empty());
    node.finish().await;
}
