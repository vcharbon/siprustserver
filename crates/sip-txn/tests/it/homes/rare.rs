//! The rarer sends of a layer on two homes, each from its transaction's home
//! or from the home its request arrived on: the re-ACK of a copy of a non-2xx
//! final, an INVITE refused at receipt, the CANCEL's 200 a relinquished
//! transaction owes, and an orphaned INVITE's ACK, and its BYE of a 2xx.

use std::sync::atomic::AtomicBool;

use call::TxnKind;
use sip_message::generators::{generate_response, GenerateResponseOpts};
use sip_message::SipMessage;
use sip_txn::{InviteRefusals, NewCallGate, ServerTxnKey};

use super::*;
use crate::common::{addr, elapse_ms};

/// The response `req` draws, under the To-tag `node`.
fn answer(req: &SipRequest, status: u16, reason: &str) -> SipResponse {
    let opts = GenerateResponseOpts { to_tag: Some("node".to_string()), ..Default::default() };
    generate_response(req, status, reason, &opts).expect("a response")
}

/// An INVITE sent on the second home, filed under `call_ref` and released
/// from that call at once: its transaction is orphaned (ADR-0034).
async fn orphaned_invite(node: &Node, call: (&str, &str), call_ref: &str) {
    let of_call = Dialog { call_ref: Some(call_ref), ..Dialog::default() };
    let invite = node_request_in("INVITE", call, of_call);
    node.txn.send_request_on(invite, addr(PEER), TxnKind::Invite, ON_SECOND).await.unwrap();
    node.txn.cancel_txns_for_call(call_ref).await.unwrap();
    elapse_ms(20).await;
}

#[tokio::test(start_paused = true)]
async fn a_copy_of_a_non_2xx_final_is_acked_again_from_the_invites_home() {
    let mut node = Node::spawn("homes-reack").await;
    let call = ("z9hG4bK-out-reack", "out-reack@192.0.2.2");
    let invite = node_request("INVITE", call);
    node.txn.send_request_on(invite, addr(PEER), TxnKind::Invite, ON_SECOND).await.unwrap();
    elapse_ms(20).await;
    node.send(SECOND, &peer_response(486, "Busy Here", "INVITE", call)).await;
    elapse_ms(20).await;
    node.send(SECOND, &peer_response(486, "Busy Here", "INVITE", call)).await;
    elapse_ms(20).await;
    let out = node.received();
    assert_eq!(wire_of(&out), ["INVITE", "ACK", "ACK"], "the copy is ACKed again (§17.1.1.2)");
    assert_all_from_second(&out);
    assert_eq!(node.handed_up().len(), 1, "the final handed up once");
    node.finish().await;
}

#[tokio::test(start_paused = true)]
async fn an_invite_refused_at_receipt_on_the_second_home_is_refused_from_it() {
    let refuse = |req: &SipRequest| {
        let opts =
            GenerateResponseOpts { to_tag: Some("refused".to_string()), ..Default::default() };
        generate_response(req, 503, "Service Unavailable", &opts)
    };
    let gated = TransactionConfig {
        invite_refusals: Some(InviteRefusals::new(Arc::new(refuse))),
        new_call_gate: Some(NewCallGate::new(Arc::new(AtomicBool::new(true)), sip_txn::class_of)),
        ..config()
    };
    let mut node = Node::spawn_with("homes-refused-invite", gated).await;
    let call = ("z9hG4bK-in-refused", "in-refused@198.51.100.10");
    node.send(SECOND, &peer_request("INVITE", SECOND, call, None)).await;
    elapse_ms(20).await;
    let out = node.received();
    assert_eq!(wire_of(&out), ["503 INVITE"], "refused before any 100 or transaction");
    assert_all_from_second(&out);
    assert!(node.handed_up().is_empty());

    node.send(SECOND, &peer_request("ACK", SECOND, call, Some("refused"))).await;
    elapse_ms(20).await;
    assert!(node.handed_up().is_empty(), "the refusal's ACK ends here");
    node.finish().await;
}

#[tokio::test(start_paused = true)]
async fn the_200_a_relinquished_transaction_owes_its_cancel_leaves_from_its_home() {
    let reason = "the 487 leaves for the node that took the call, which no connection reaches";
    let harness = Harness::over_datagrams("homes-owed-cancel-200", TRANSIT, reason);
    let mut node = Node::spawn_over(harness, held(), |first| first).await;
    let call = ("z9hG4bK-in-owed", "in-owed@198.51.100.10");
    node.send(SECOND, &peer_request("INVITE", SECOND, call, None)).await;
    elapse_ms(20).await;
    let invite = node.request_on_second();
    node.txn.send_response(node_response(180, "Ringing", call), addr(PEER)).await.unwrap();
    elapse_ms(20).await;
    node.send(SECOND, &peer_request("CANCEL", SECOND, call, None)).await;
    elapse_ms(20).await;
    assert_eq!(wire_of(&node.received()), ["180 INVITE"], "the CANCEL's answers are held");

    let key = ServerTxnKey::of(&invite).expect("a branch");
    assert_eq!(node.txn.relinquish_server(key).await, Ok(true));
    elapse_ms(20).await;
    let owed = node.received();
    assert_eq!(wire_of(&owed), ["200 CANCEL"], "the 487 is the serving node's to send");
    assert_all_from_second(&owed);

    let terminated = answer(&invite, 487, "Request Terminated");
    let image = terminated.image().to_vec();
    node.txn.send_raw_on(call.1, image, addr(PEER), ON_SECOND).await.unwrap();
    elapse_ms(20).await;
    let out = node.received();
    assert_eq!(wire_of(&out), ["487 INVITE"]);
    assert_all_from_second(&out);
    node.send(SECOND, &peer_request("ACK", SECOND, call, Some("node"))).await;
    elapse_ms(20).await;
    let _ = node.events();
    node.finish().await;
}

#[tokio::test(start_paused = true)]
async fn an_orphaned_invites_ack_and_bye_of_a_2xx_leave_from_its_home() {
    let mut node = Node::spawn("homes-orphan-2xx").await;
    let call = ("z9hG4bK-out-orphan-2xx", "out-orphan-2xx@192.0.2.2");
    orphaned_invite(&node, call, "call-orphan-2xx").await;
    node.send(SECOND, &peer_response(200, "OK", "INVITE", call)).await;
    elapse_ms(20).await;
    let out = node.received();
    assert_eq!(wire_of(&out), ["INVITE", "ACK", "BYE"], "the layer ACKs and ends the dialog");
    assert_all_from_second(&out);
    assert!(node.handed_up().is_empty(), "an orphan has no consumer");

    let bye = match &out[2].1 {
        SipMessage::Request(bye) => bye.clone(),
        other => panic!("a BYE: {other:?}"),
    };
    let bye_branch = bye.top_via().branch().unwrap_or_default().to_string();
    let ok = peer_response_in(200, "OK", ("BYE", bye.cseq().seq()), (&bye_branch, call.1));
    node.send(SECOND, &ok).await;
    elapse_ms(20).await;
    assert!(node.received().is_empty());
    node.finish().await;
}

#[tokio::test(start_paused = true)]
async fn an_orphaned_invites_ack_of_a_non_2xx_leaves_from_its_home() {
    let mut node = Node::spawn("homes-orphan-486").await;
    let call = ("z9hG4bK-out-orphan-486", "out-orphan-486@192.0.2.2");
    orphaned_invite(&node, call, "call-orphan-486").await;
    node.send(SECOND, &peer_response(486, "Busy Here", "INVITE", call)).await;
    elapse_ms(20).await;
    let out = node.received();
    assert_eq!(wire_of(&out), ["INVITE", "ACK"]);
    assert_all_from_second(&out);
    assert!(node.handed_up().is_empty(), "an orphan has no consumer");
    node.finish().await;
}
