//! Client transactions on the second home: the request, its
//! retransmissions, its CANCEL and the ACK of its non-2xx final leave from
//! it, and a response arriving on the first home is dropped and counted.

use call::TxnKind;

use super::*;
use crate::common::{addr, elapse_ms};

#[tokio::test(start_paused = true)]
async fn an_invite_sent_on_the_second_home_retransmits_and_acks_its_486_from_it() {
    let mut node = Node::spawn_resending("homes-client-invite", config()).await;
    let call = ("z9hG4bK-out-busy", "out-busy@192.0.2.2");
    let invite = node_request("INVITE", call);
    node.txn.send_request_on(invite, addr(PEER), TxnKind::Invite, ON_SECOND).await.unwrap();
    elapse_ms(1_600).await;
    let out = node.received();
    assert_eq!(wire_of(&out), ["INVITE", "INVITE", "INVITE"], "Timer A's two copies");
    assert_all_from_second(&out);

    node.send(SECOND, &peer_response(486, "Busy Here", "INVITE", call)).await;
    elapse_ms(50).await;
    let out = node.received();
    assert_eq!(wire_of(&out), ["ACK"], "the 486 is ACKed hop by hop (§17.1.1.3)");
    assert_all_from_second(&out);
    let handed_up = node.handed_up();
    assert!(
        matches!(handed_up.as_slice(), [(home, SipMessage::Response(r))] if *home == ON_SECOND && r.status() == 486),
        "the 486 handed up with the second home: {handed_up:?}"
    );
    node.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_cancel_of_an_invite_sent_on_the_second_home_and_its_ack_leave_from_it() {
    let node = Node::spawn("homes-client-cancel").await;
    let call = ("z9hG4bK-out-cancel", "out-cancel@192.0.2.2");
    let invite = node_request("INVITE", call);
    node.txn.send_request_on(invite, addr(PEER), TxnKind::Invite, ON_SECOND).await.unwrap();
    elapse_ms(50).await;
    node.send(SECOND, &peer_response(180, "Ringing", "INVITE", call)).await;
    elapse_ms(50).await;

    let cancel = node_request("CANCEL", call);
    node.txn.send_request(cancel, addr(PEER), TxnKind::Invite).await.unwrap();
    elapse_ms(50).await;
    node.send(SECOND, &peer_response(200, "OK", "CANCEL", call)).await;
    node.send(SECOND, &peer_response(487, "Request Terminated", "INVITE", call)).await;
    elapse_ms(50).await;
    let out = node.received();
    assert_eq!(
        wire_of(&out),
        ["INVITE", "CANCEL", "ACK"],
        "a CANCEL leaves from its INVITE's home whatever its command names (§9.1)"
    );
    assert_all_from_second(&out);
    node.finish().await;
}

#[tokio::test(start_paused = true)]
async fn the_tus_ack_of_a_2xx_leaves_from_its_invites_home_whatever_its_command_names() {
    let mut node = Node::spawn("homes-client-2xx-ack").await;
    let call = ("z9hG4bK-out-2xx", "out-2xx@192.0.2.2");
    let of_call = Dialog { call_ref: Some("call-2xx"), ..Dialog::default() };
    let invite = node_request_in("INVITE", call, of_call);
    node.txn.send_request_on(invite, addr(PEER), TxnKind::Invite, ON_SECOND).await.unwrap();
    elapse_ms(50).await;
    node.send(SECOND, &peer_response(200, "OK", "INVITE", call)).await;
    elapse_ms(50).await;
    assert_eq!(node.handed_up().len(), 1, "the 2xx handed up to the TU");

    let in_dialog = Dialog { to_tag: Some("peer"), ..of_call };
    let ack = node_request_in("ACK", ("z9hG4bK-out-2xx-ack", call.1), in_dialog);
    node.txn.send_request(ack, addr(PEER), TxnKind::Invite).await.unwrap();
    elapse_ms(50).await;
    let out = node.received();
    assert_eq!(wire_of(&out), ["INVITE", "ACK"]);
    assert_all_from_second(&out);

    let bye_call = ("z9hG4bK-out-2xx-bye", call.1);
    let bye = node_request_in("BYE", bye_call, Dialog { cseq: 2, ..in_dialog });
    node.txn.send_request_on(bye, addr(PEER), TxnKind::NonInvite, ON_SECOND).await.unwrap();
    elapse_ms(50).await;
    node.send(SECOND, &peer_response_in(200, "OK", ("BYE", 2), bye_call)).await;
    elapse_ms(50).await;
    assert_eq!(wire_of(&node.received()), ["BYE"]);
    node.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_response_on_another_home_than_its_transaction_is_dropped_and_counted() {
    let mut node = Node::spawn_resending("homes-response-off-home", config()).await;
    let call = ("z9hG4bK-out-off-home", "out-off-home@192.0.2.2");
    let invite = node_request("INVITE", call);
    node.txn.send_request_on(invite, addr(PEER), TxnKind::Invite, ON_SECOND).await.unwrap();
    elapse_ms(50).await;
    let _ = node.received();

    node.send(FIRST, &peer_response(486, "Busy Here", "INVITE", call)).await;
    elapse_ms(50).await;
    assert_eq!(node.txn.metrics().responses_off_home(), 1, "dropped and counted (§18.1.2)");
    assert!(node.received().is_empty(), "no ACK: the transaction took nothing");
    assert!(node.handed_up().is_empty(), "nothing handed up");
    elapse_ms(500).await;
    assert_eq!(wire_of(&node.received()), ["INVITE"], "the transaction still waits, on Timer A");

    node.send(SECOND, &peer_response(486, "Busy Here", "INVITE", call)).await;
    elapse_ms(50).await;
    let out = node.received();
    assert_eq!(wire_of(&out), ["ACK"], "the same 486 on the right home completes it");
    assert_all_from_second(&out);
    assert_eq!(node.handed_up().len(), 1, "the 486 handed up once");
    assert_eq!(node.txn.metrics().responses_off_home(), 1);
    node.finish().await;
}

/// The TU sends its OPTIONS on the second home twice on one branch: the
/// second send displaces the first's transaction, whose place in its Call-ID's
/// budget on that home is given back, and the peer's 200 completes the one
/// left.
#[tokio::test(start_paused = true)]
async fn a_request_sent_again_on_its_branch_on_the_second_home_displaces_its_transaction() {
    let budget = sip_txn::CallIdBudget { messages: 8, entries: 16 };
    let counted = sip_txn::TransactionConfig { call_id_budget: Some(budget), ..config() };
    let mut node = Node::spawn_with("homes-client-displaced", counted).await;
    let call = ("z9hG4bK-out-displaced", "out-displaced@192.0.2.2");
    for _ in 0..2 {
        let options = node_request("OPTIONS", call);
        node.txn.send_request_on(options, addr(PEER), TxnKind::NonInvite, ON_SECOND).await.unwrap();
    }
    assert_eq!(node.txn.metrics().active_transactions(), 1, "the second displaced the first");
    elapse_ms(20).await;
    let out = node.received();
    assert_eq!(wire_of(&out), ["OPTIONS", "OPTIONS"]);
    assert_all_from_second(&out);

    node.send(SECOND, &peer_response(200, "OK", "OPTIONS", call)).await;
    elapse_ms(20).await;
    assert_eq!(node.handed_up().len(), 1, "the 200 handed up once");
    elapse_ms(6_000).await;
    assert_eq!(node.txn.metrics().active_transactions(), 0, "Timer K ended it");
    assert!(node.received().is_empty(), "no retransmission of the displaced one");
    assert_eq!(node.txn.metrics().message_budget_trips(), 0);
    node.finish().await;
}

/// The off-home copies of a response spend no budget: the five dropped on
/// the first home would trip a budget of four there were they counted.
#[tokio::test(start_paused = true)]
async fn a_response_dropped_off_its_home_counts_under_no_call_id() {
    let budget = sip_txn::CallIdBudget { messages: 4, entries: 16 };
    let counted = sip_txn::TransactionConfig { call_id_budget: Some(budget), ..config() };
    let mut node = Node::spawn_with("homes-response-off-home-uncounted", counted).await;
    let call = ("z9hG4bK-out-off-home-uncounted", "out-off-home-uncounted@192.0.2.2");
    let invite = node_request("INVITE", call);
    node.txn.send_request_on(invite, addr(PEER), TxnKind::Invite, ON_SECOND).await.unwrap();
    elapse_ms(20).await;
    let _ = node.received();

    for _ in 0..5 {
        node.send(FIRST, &peer_response(486, "Busy Here", "INVITE", call)).await;
    }
    elapse_ms(20).await;
    let metrics = node.txn.metrics();
    assert_eq!(metrics.responses_off_home(), 5, "each is dropped and counted (§18.1.2)");
    assert_eq!(metrics.message_budget_trips(), 0, "none counts under its Call-ID");
    assert!(node.events().is_empty(), "no trip told, nothing handed up");

    node.send(SECOND, &peer_response(486, "Busy Here", "INVITE", call)).await;
    elapse_ms(20).await;
    let out = node.received();
    assert_eq!(wire_of(&out), ["ACK"]);
    assert_all_from_second(&out);
    assert_eq!(node.handed_up().len(), 1, "the 486 handed up once");
    node.finish().await;
}
