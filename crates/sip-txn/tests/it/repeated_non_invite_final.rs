//! A client non-INVITE transaction holds its final for Timer K (RFC 3261
//! §17.1.2.2): the UAS answers every copy of the request it receives
//! (§17.2.2), so a request sent twice draws its final twice, and the first
//! alone reaches the consumer.

use crate::common::{self, *};
use call::TxnKind;
use sip_message::{SipMessage, SipRequest};
use sip_txn::{TransactionEvent, TxnSeed};

const TRANSIT: u64 = 5;
/// Past the transit of what was just injected.
const LANDED: u64 = 20;
/// T4, the longest a message stays in the network (§17.1.2.2).
const T4: u64 = 5_000;
const CALL_REF: &str = "self|call-K";

/// The status of each response handed up, and whether it matched a client
/// transaction; any other event fails the test.
fn responses(events: &[TransactionEvent]) -> Vec<(u16, bool)> {
    let of = |event: &TransactionEvent| match event {
        TransactionEvent::Message { message, matched_client_txn, .. } => match message.as_ref() {
            SipMessage::Response(resp) => Some((resp.status(), *matched_client_txn)),
            SipMessage::Request(_) => None,
        },
        _ => None,
    };
    events.iter().map(|e| of(e).unwrap_or_else(|| panic!("no response: {e:?}"))).collect()
}

fn active(stack: &Stack) -> usize {
    stack.txn.metrics().active_transactions()
}

/// An in-dialog BYE of the call [`CALL_REF`].
fn bye(branch: &str, call_id: &str) -> SipRequest {
    let invite = invite_with_cr_lg(CALL_REF, call_id, branch, "b-1");
    let text = String::from_utf8(invite.image().to_vec()).expect("utf-8");
    let bye = text
        .replace("INVITE", "BYE")
        .replace("To: <sip:bob@192.0.2.20:5060>", "To: <sip:bob@192.0.2.20:5060>;tag=peer-tag");
    request_of(bye.as_bytes())
}

/// A BYE retransmitted once by Timer E, its 200 on the way: the peer answers
/// both copies. The first 200 reaches the consumer, the second does not; the
/// transaction leaves T4 after the first, and a 200 later still matches
/// nothing.
#[tokio::test(start_paused = true)]
async fn the_200_to_a_retransmitted_bye_is_absorbed_until_t4() {
    let mut stack = Stack::build(TRANSIT, 64, 64).await;
    let (branch, call_id) = ("z9hG4bK-K1", "callid-K1");
    stack.txn.send_request(bye(branch, call_id), addr(PEER), TxnKind::NonInvite).await.unwrap();
    elapse_ms(600).await;
    assert_eq!(count_requests(&stack.drain_peer(), "BYE"), 2, "sent again at T1");

    let ok = response_bytes(200, "OK", "BYE", branch, call_id, true);
    stack.inject(&ok).await;
    stack.inject(&ok).await;
    elapse_ms(LANDED).await;
    assert_eq!(responses(&stack.drain_events()), vec![(200, true)], "one final, handed up once");

    elapse_ms(T4 - 200).await;
    stack.inject(&ok).await;
    elapse_ms(LANDED).await;
    assert!(stack.drain_events().is_empty(), "absorbed until T4");
    assert_eq!(active(&stack), 1, "held until T4 after the first final");
    assert!(stack.drain_peer().is_empty(), "the first final ended Timer E");

    elapse_ms(200).await;
    assert_eq!(active(&stack), 0, "Timer K ends it");
    assert_eq!(stack.txn.metrics().timer_queue_len(), 0, "with every timer it had");
    assert_eq!(stack.txn.metrics().sweep_reaped(), 0, "by its own timer");
    stack.inject(&ok).await;
    elapse_ms(LANDED).await;
    assert_eq!(responses(&stack.drain_events()), vec![(200, false)], "a stray of no transaction");
}

/// Whatever follows the first final is absorbed: another final, a
/// provisional late on the wire.
#[tokio::test(start_paused = true)]
async fn a_completed_transaction_absorbs_another_final_and_a_late_provisional() {
    let mut stack = Stack::build(TRANSIT, 64, 64).await;
    let (branch, call_id) = ("z9hG4bK-K2", "callid-K2");
    stack.txn.send_request(bye(branch, call_id), addr(PEER), TxnKind::NonInvite).await.unwrap();
    stack.inject(&response_bytes(407, "Challenged", "BYE", branch, call_id, true)).await;
    elapse_ms(LANDED).await;
    assert_eq!(responses(&stack.drain_events()), vec![(407, true)]);

    for (status, reason) in [(100, "Trying"), (183, "Late"), (200, "OK"), (481, "Gone")] {
        stack.inject(&response_bytes(status, reason, "BYE", branch, call_id, true)).await;
        elapse_ms(LANDED).await;
        assert!(stack.drain_events().is_empty(), "the {status} is absorbed");
    }
}

/// The final of a transaction its call released reaches nobody, and neither
/// does a repeat of it.
#[tokio::test(start_paused = true)]
async fn an_orphaned_transaction_surfaces_neither_its_final_nor_a_repeat() {
    let mut stack = Stack::build(TRANSIT, 64, 64).await;
    let (branch, call_id) = ("z9hG4bK-K3", "callid-K3");
    stack.txn.send_request(bye(branch, call_id), addr(PEER), TxnKind::NonInvite).await.unwrap();
    stack.txn.cancel_txns_for_call(CALL_REF).await.unwrap();

    let ok = response_bytes(200, "OK", "BYE", branch, call_id, true);
    for copy in ["the final", "its repeat"] {
        stack.inject(&ok).await;
        elapse_ms(LANDED).await;
        assert!(stack.drain_events().is_empty(), "{copy} has no consumer");
    }
    elapse_ms(T4).await;
    assert_eq!(active(&stack), 0);
    assert_eq!(stack.txn.metrics().orphaned_transactions(), 0);
}

/// Over a connection a request leaves once from one node, and once more from
/// the node that takes its call over: the first copy's final and the second's
/// may both reach that node.
#[tokio::test(start_paused = true)]
async fn a_request_seeded_over_a_connection_hands_up_one_of_its_two_finals() {
    let mut stack = Stack::over_connections(PEER, common::config()).await;
    let (branch, call_id) = ("z9hG4bK-K4", "callid-K4");
    let request = bye(branch, call_id);
    let seed = TxnSeed::ClientNonInvite { request, dest: addr(PEER), bound_ms: 32_000 };
    assert_eq!(stack.txn.seed(CALL_REF, vec![seed]).await.unwrap(), 1);
    elapse_ms(LANDED).await;
    assert_eq!(count_requests(&stack.drain_peer(), "BYE"), 1);

    stack.inject(&response_bytes(200, "OK", "BYE", branch, call_id, true)).await;
    stack.inject(&response_bytes(481, "Gone", "BYE", branch, call_id, true)).await;
    elapse_ms(LANDED).await;
    assert_eq!(responses(&stack.drain_events()), vec![(200, true)]);
}
