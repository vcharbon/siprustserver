//! Client INVITE seeds of a hop already reported dead: one bounded by what is
//! left of its first copy's Timer B, one Timer B ended (RFC 3261 §17.1.1.2).

use crate::common;
use common::*;
use sip_message::{SipMessage, SipRequest};
use sip_txn::{TransactionEvent, TxnSeed};

const CALL_REF: &str = "w0|seed-bound@10.0.0.9|atag";
const CALL_ID: &str = "seed-bound";
const BRANCH: &str = "z9hG4bK-seed-bound";

/// Timer B and the hold that follows a give-up, 64·T1 each.
const HOLD_MS: u64 = 32_000;

fn invite() -> SipRequest {
    invite_with_cr_lg(CALL_REF, CALL_ID, BRANCH, "b-1")
}

fn cancel() -> Option<Box<SipRequest>> {
    let handle =
        sip_message::generators::InviteClientTransactionHandle { original_invite: invite() };
    let cancel = sip_message::generators::generate_cancel(&handle, &[]);
    Some(Box::new(cancel.expect("the CANCEL builds")))
}

fn requests(sent: &[SipMessage]) -> Vec<String> {
    sent.iter()
        .filter_map(|m| match m {
            SipMessage::Request(r) => Some(r.method().as_str().to_string()),
            SipMessage::Response(_) => None,
        })
        .collect()
}

fn timed_out(events: &[TransactionEvent]) -> bool {
    events.iter().any(|e| matches!(e, TransactionEvent::Timeout { .. }))
}

/// It gives up at what is left of Timer B, its end unreported, and is held
/// 64·T1 from there.
#[tokio::test(start_paused = true)]
async fn a_seed_inside_timer_b_ends_there_unreported() {
    let mut stack = Stack::build(5, 64, 64).await;
    let seed = TxnSeed::ClientInvite {
        invite: invite(),
        dest: addr(PEER),
        provisional: false,
        cancel: cancel(),
        ack_ahead: None,
        bound_ms: Some(20_000),
    };
    stack.txn.seed(CALL_REF, vec![seed]).await.unwrap();
    elapse_ms(20_000 + HOLD_MS - 100).await;
    assert_eq!(requests(&stack.drain_peer()), ["INVITE"], "sent once more, at the seed");
    assert_eq!(stack.txn.metrics().active_transactions(), 1, "held past its give-up");
    elapse_ms(200).await;
    assert_eq!(stack.txn.metrics().active_transactions(), 0);
    assert!(!timed_out(&stack.drain_events()), "its hop was reported dead already");
}

/// Nothing is sent for it until the hop rings, which releases its CANCEL.
#[tokio::test(start_paused = true)]
async fn a_seed_past_timer_b_sends_only_the_cancel_a_late_provisional_releases() {
    let stack = Stack::build(5, 64, 64).await;
    let given_up = TxnSeed::ClientGivenUp {
        invite: invite(),
        dest: addr(PEER),
        cancel: cancel(),
        bound_ms: 9_000,
    };
    assert_eq!(stack.txn.seed(CALL_REF, vec![given_up]).await.unwrap(), 1);
    elapse_ms(8_000).await;
    assert_eq!(requests(&stack.drain_peer()), [""; 0], "nothing leaves at the seed");

    stack.inject(&response_bytes(180, "Ringing", "INVITE", BRANCH, CALL_ID, true)).await;
    elapse_ms(20).await;
    assert_eq!(requests(&stack.drain_peer()), ["CANCEL"]);
    stack.inject(&response_bytes(200, "OK", "CANCEL", BRANCH, CALL_ID, true)).await;
    stack.inject(&response_bytes(487, "Request Terminated", "INVITE", BRANCH, CALL_ID, true)).await;
    elapse_ms(20).await;
    assert_eq!(requests(&stack.drain_peer()), ["ACK"]);
}

/// A late 200 goes up once, for the TU to ACK and BYE (RFC 3261 §13.2.2.4),
/// and drops the CANCEL.
#[tokio::test(start_paused = true)]
async fn a_late_200_to_a_seed_past_timer_b_goes_up_and_drops_its_cancel() {
    let mut stack = Stack::build(5, 64, 64).await;
    let given_up = TxnSeed::ClientGivenUp {
        invite: invite(),
        dest: addr(PEER),
        cancel: cancel(),
        bound_ms: 9_000,
    };
    stack.txn.seed(CALL_REF, vec![given_up]).await.unwrap();
    stack.inject(&response_bytes(200, "OK", "INVITE", BRANCH, CALL_ID, true)).await;
    elapse_ms(20).await;
    let taken = stack.drain_events().iter().filter(|e| takes_a_200(e)).count();
    assert_eq!(taken, 1);
    assert_eq!(requests(&stack.drain_peer()), [""; 0], "no CANCEL past the final");
}

fn takes_a_200(event: &TransactionEvent) -> bool {
    match event {
        TransactionEvent::Message { message, matched_client_txn: true, .. } => {
            matches!(message.as_ref(), SipMessage::Response(r) if r.status() == 200)
        }
        _ => false,
    }
}

/// A hop that stays silent leaves nothing past the hold.
#[tokio::test(start_paused = true)]
async fn a_seed_past_timer_b_is_gone_at_the_end_of_its_hold() {
    let mut stack = Stack::build(5, 64, 64).await;
    let given_up = TxnSeed::ClientGivenUp {
        invite: invite(),
        dest: addr(PEER),
        cancel: cancel(),
        bound_ms: 9_000,
    };
    stack.txn.seed(CALL_REF, vec![given_up]).await.unwrap();
    elapse_ms(9_100).await;
    assert_eq!(stack.txn.metrics().active_transactions(), 0);
    assert!(!timed_out(&stack.drain_events()));
}
