//! What a client non-INVITE transaction waiting out Timer K (RFC 3261
//! §17.1.2.2) still is to its call: nothing in flight. The call's transactions
//! are counted, watched and released as if it had left, and a node that hands
//! the call over keeps nothing of it.

use crate::common::*;
use call::TxnKind;
use sip_message::{SipMessage, SipRequest};
use sip_txn::{TransactionEvent, TxnSeed};

const TRANSIT: u64 = 5;
/// Past the transit of what was just injected.
const LANDED: u64 = 20;
const CALL_REF: &str = "self|call-S";
const CALL_ID: &str = "callid-S";
const BRANCH: &str = "z9hG4bK-S";

/// An in-dialog INFO of the call [`CALL_REF`].
fn info() -> SipRequest {
    let invite = invite_with_cr_lg(CALL_REF, CALL_ID, BRANCH, "b-1");
    let text = String::from_utf8(invite.image().to_vec()).expect("utf-8");
    let info = text
        .replace("INVITE", "INFO")
        .replace("To: <sip:bob@192.0.2.20:5060>", "To: <sip:bob@192.0.2.20:5060>;tag=peer-tag");
    request_of(info.as_bytes())
}

fn ok() -> Vec<u8> {
    response_bytes(200, "OK", "INFO", BRANCH, CALL_ID, true)
}

/// The events of a stack drained: each response's match, and how many
/// `CallQuiesced` followed.
fn drained(stack: &mut Stack) -> (Vec<bool>, usize) {
    let events = stack.drain_events();
    let quiesced = events.iter().filter(|e| matches!(e, TransactionEvent::CallQuiesced { .. }));
    let quiesced = quiesced.count();
    let matched = events.iter().filter_map(|e| match e {
        TransactionEvent::Message { message, matched_client_txn, .. } => {
            matches!(message.as_ref(), SipMessage::Response(_)).then_some(*matched_client_txn)
        }
        _ => None,
    });
    (matched.collect(), quiesced)
}

/// A stack whose call sent an INFO, watched for its self-release.
async fn sent() -> Stack {
    let stack = Stack::build(TRANSIT, 64, 64).await;
    stack.txn.send_request(info(), addr(PEER), TxnKind::NonInvite).await.unwrap();
    stack.txn.watch_self_release(CALL_REF, &[]).await.unwrap();
    stack
}

/// The final takes the transaction off its call's books: none is counted, none
/// waits for a message, and the watched call is quiesced in that turn, once.
#[tokio::test(start_paused = true)]
async fn a_final_quiesces_its_call_without_waiting_for_timer_k() {
    let mut stack = sent().await;
    assert_eq!(stack.txn.active_txn_count_for_call(CALL_REF, &[]).await.unwrap(), 1);
    assert_eq!(stack.txn.unanswered().await.unwrap(), 1);

    stack.inject(&ok()).await;
    elapse_ms(LANDED).await;
    assert_eq!(drained(&mut stack), (vec![true], 1));
    assert_eq!(stack.txn.active_txn_count_for_call(CALL_REF, &[]).await.unwrap(), 0);
    assert_eq!(stack.txn.unanswered().await.unwrap(), 0);
    assert_eq!(stack.txn.metrics().active_transactions(), 1, "held");

    elapse_ms(6_000).await;
    assert_eq!(drained(&mut stack), (vec![], 0), "its leaving says nothing more");
    assert_eq!(stack.txn.metrics().active_transactions(), 0);
}

/// The release of the call orphans nothing: the held transaction owes nothing,
/// and absorbs a repeat past the release.
#[tokio::test(start_paused = true)]
async fn a_release_orphans_no_answered_request() {
    let mut stack = sent().await;
    stack.inject(&ok()).await;
    elapse_ms(LANDED).await;
    let _ = stack.drain_events();

    stack.txn.cancel_txns_for_call(CALL_REF).await.unwrap();
    assert_eq!(stack.txn.metrics().txn_orphaned_on_call_evict(), 0);
    assert_eq!(stack.txn.metrics().orphaned_transactions(), 0);
    stack.inject(&ok()).await;
    elapse_ms(LANDED).await;
    assert_eq!(drained(&mut stack), (vec![], 0), "absorbed");
    elapse_ms(6_000).await;
    assert_eq!(stack.txn.metrics().active_transactions(), 0);
}

/// A release that leaves the call to another node relinquishes its Accepted
/// INVITEs alone: the answered request owes no ACK and no BYE, and absorbs a
/// repeat that would take the call over again.
#[tokio::test(start_paused = true)]
async fn a_shed_copy_still_absorbs_the_repeated_final() {
    let mut stack = sent().await;
    stack.inject(&ok()).await;
    elapse_ms(LANDED).await;
    let _ = stack.drain_events();

    assert_eq!(stack.txn.relinquish_accepted_of_call(CALL_REF).await.unwrap(), 0);
    stack.txn.cancel_txns_for_call(CALL_REF).await.unwrap();
    stack.inject(&ok()).await;
    elapse_ms(LANDED).await;
    assert_eq!(drained(&mut stack), (vec![], 0), "absorbed");
}

/// A node that hands the whole call over keeps no hold: a repeat of the final
/// is a new arrival, and the request, seeded again under its branch, opens its
/// transaction.
#[tokio::test(start_paused = true)]
async fn a_relinquished_call_leaves_no_hold_on_its_answered_requests() {
    let mut stack = sent().await;
    stack.inject(&ok()).await;
    elapse_ms(LANDED).await;
    let _ = stack.drain_events();

    assert_eq!(stack.txn.relinquish_call(CALL_REF).await.unwrap(), 1);
    assert_eq!(stack.txn.metrics().active_transactions(), 0);
    assert_eq!(stack.txn.metrics().timer_queue_len(), 0);
    stack.inject(&ok()).await;
    elapse_ms(LANDED).await;
    assert_eq!(drained(&mut stack), (vec![false], 0), "a new arrival");

    let seed = TxnSeed::ClientNonInvite { request: info(), dest: addr(PEER), bound_ms: 32_000 };
    assert_eq!(stack.txn.seed(CALL_REF, vec![seed]).await.unwrap(), 1);
    stack.inject(&ok()).await;
    elapse_ms(LANDED).await;
    assert_eq!(drained(&mut stack), (vec![true], 0), "its final is handed up");
}
