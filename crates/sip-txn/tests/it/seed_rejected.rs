//! A server INVITE this stack refused, seeded Completed on its final
//! (RFC 3261 §17.2.1): sent on Timer G until the ACK, which the transaction
//! absorbs, or hands up once when the seed says it is awaited.

use crate::common;
use common::*;
use sip_txn::TxnSeed;

const TRANSIT: u64 = 5;
const CALL_REF: &str = "w0|seeded-call@10.0.0.9|atag";

/// A non-2xx seeded Completed (RFC 3261 §17.2.1) sends its final on Timer G
/// from the seed — the record may be ahead of the wire — answers a copy of
/// its INVITE with it, and stops at the ACK, which it absorbs.
#[tokio::test(start_paused = true)]
async fn a_rejected_seed_sends_its_final_until_the_ack() {
    let mut stack = Stack::build(TRANSIT, 64, 64).await;
    let (branch, call_id) = ("z9hG4bK-seed-rejected", "seed-rejected");
    let response =
        parse_response(&response_bytes(486, "Busy Here", "INVITE", branch, call_id, true));
    let seed = TxnSeed::ServerRejected {
        response,
        dest: addr(PEER),
        leg_id: Some("a".to_string()),
        bound_ms: None,
        awaits_ack: false,
    };
    assert_eq!(stack.txn.seed(CALL_REF, vec![seed]).await.unwrap(), 1);
    elapse_ms(20).await;
    assert!(stack.drain_peer().is_empty(), "nothing at the seed");
    elapse_ms(600).await;
    assert_eq!(count_responses(&stack.drain_peer(), 486), 1, "Timer G sends it");

    stack.inject(&inbound_request("INVITE", branch, call_id, None)).await;
    elapse_ms(20).await;
    assert_eq!(count_responses(&stack.drain_peer(), 486), 1, "a copy of the INVITE draws it");
    assert!(stack.drain_events().is_empty(), "the copy is not handed up");

    stack.inject(&inbound_request("ACK", branch, call_id, Some("peer-tag"))).await;
    elapse_ms(20).await;
    assert!(stack.drain_events().is_empty(), "the ACK is absorbed");
    elapse_ms(10_000).await;
    assert_eq!(count_responses(&stack.drain_peer(), 486), 0, "the ACK stopped Timer G");
    assert_eq!(stack.txn.active_txn_count_for_call(CALL_REF, &[]).await.unwrap(), 0);
}

/// A refusal seeded with its ACK awaited hands up the ACK that ends it, once
/// (RFC 3261 §14.1), whether the seed opened its transaction or a copy of the
/// INVITE had.
#[tokio::test(start_paused = true)]
async fn a_rejected_seed_awaiting_its_ack_hands_it_up_once() {
    for copy_first in [false, true] {
        let mut stack = Stack::build(TRANSIT, 64, 64).await;
        let (branch, call_id) = ("z9hG4bK-seed-awaited", "seed-awaited");
        if copy_first {
            stack.inject(&inbound_request("INVITE", branch, call_id, None)).await;
            elapse_ms(20).await;
            stack.drain_events();
        }
        let image = response_bytes(491, "Request Pending", "INVITE", branch, call_id, true);
        let seed = TxnSeed::ServerRejected {
            response: parse_response(&image),
            dest: addr(PEER),
            leg_id: None,
            bound_ms: Some(10_000),
            awaits_ack: true,
        };
        assert_eq!(stack.txn.seed(CALL_REF, vec![seed]).await.unwrap(), 1);
        for handed_up in [1, 0] {
            stack.inject(&inbound_request("ACK", branch, call_id, Some("peer-tag"))).await;
            elapse_ms(20).await;
            assert_eq!(stack.drain_events().len(), handed_up, "copy first: {copy_first}");
        }
    }
}
