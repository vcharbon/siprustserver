//! A provisional to an INVITE client transaction in Completed (RFC 3261
//! §17.1.1.2): the transaction took a non-2xx final and ACKed it, and its
//! state machine has no arc that hands a 1xx to the TU there. The late 1xx is
//! absorbed, and the transaction still re-ACKs each retransmission of its
//! final until Timer D.

use crate::common::*;
use call::TxnKind;

const TRANSIT: u64 = 5;

/// INVITE, 100, 408 ACKed, then a tagged 180 the network delivered late:
/// nothing reaches the TU and nothing leaves on the wire; the 408 repeated
/// after it is re-ACKed and absorbed.
#[tokio::test(start_paused = true)]
async fn a_180_after_the_invites_408_is_absorbed_and_the_408_still_re_acked() {
    let mut stack = Stack::build(TRANSIT, 64, 64).await;
    let branch = "z9hG4bK-late-180";
    let call_id = "late-180-call";
    stack
        .txn
        .send_request(outbound_request("INVITE", branch), addr(PEER), TxnKind::Invite)
        .await
        .unwrap();
    elapse_ms(60).await;
    let _ = stack.drain_peer();

    stack.inject(&response_bytes(100, "Trying", "INVITE", branch, call_id, false)).await;
    stack.inject(&response_bytes(408, "Request Timeout", "INVITE", branch, call_id, true)).await;
    elapse_ms(60).await;
    assert_eq!(count_requests(&stack.drain_peer(), "ACK"), 1, "the 408 is ACKed");
    assert_eq!(stack.drain_events().len(), 1, "the 408 reaches the TU, once");

    stack.inject(&response_bytes(180, "Ringing", "INVITE", branch, call_id, true)).await;
    elapse_ms(60).await;
    assert_eq!(stack.drain_events().len(), 0, "a 1xx in Completed reaches no TU");
    assert!(stack.drain_peer().is_empty(), "the late 180 draws nothing on the wire");

    stack.inject(&response_bytes(408, "Request Timeout", "INVITE", branch, call_id, true)).await;
    elapse_ms(60).await;
    assert_eq!(count_requests(&stack.drain_peer(), "ACK"), 1, "the repeated 408 is re-ACKed");
    assert!(stack.drain_events().is_empty(), "the repeated 408 is absorbed");
}
