//! Client INVITE seeds and the bounds of a hop that says nothing (RFC 3261
//! §17.1.1.2): a hop already reported dead, inside its first copy's Timer B and
//! past it, and a hop nothing is known of.

use crate::common;
use call::TxnTimeoutKind;
use common::*;
use sip_message::{SipMessage, SipRequest};
use sip_txn::{TransactionConfig, TransactionEvent, TxnSeed};

const CALL_REF: &str = "w0|seed-bound@10.0.0.9|atag";
const CALL_ID: &str = "seed-bound";
const BRANCH: &str = "z9hG4bK-seed-bound";

/// Timer B and the hold that follows a give-up, 64·T1 each.
const HOLD_MS: u64 = 32_000;

/// The first-response deadline of [`first_response_stack`].
const FIRST_RESPONSE_MS: u64 = 5_000;

/// The bound of an INVITE in Proceeding, past Timer B.
const RINGING_MS: u64 = 60_000;

async fn first_response_stack() -> Stack {
    let config = TransactionConfig {
        udp_queue_max: 64,
        invite_initial_timeout_ms: RINGING_MS,
        invite_first_response_timeout_ms: FIRST_RESPONSE_MS,
        ..common::config()
    };
    Stack::build_with_config(5, 64, config).await
}

/// The seed of an INVITE the record holds no word of the hop for.
fn unheard() -> TxnSeed {
    TxnSeed::ClientInvite {
        invite: invite(),
        dest: addr(PEER),
        provisional: false,
        cancel: None,
        ack_ahead: None,
        bound_ms: None,
    }
}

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

/// Nothing on record says the hop is alive or dead: the seed runs as an INVITE
/// sent now. Silent to the copies Timer A paces from the seed, the hop is
/// reported dead once, at the first-response deadline, and Timer B ends the
/// transaction (ADR-0044).
#[tokio::test(start_paused = true)]
async fn a_seed_of_a_hop_that_stays_silent_reports_it_dead_at_the_first_response_deadline() {
    let mut stack = first_response_stack().await;
    stack.txn.seed(CALL_REF, vec![unheard()]).await.unwrap();
    elapse_ms(FIRST_RESPONSE_MS - 100).await;
    assert_eq!(requests(&stack.drain_peer()), ["INVITE"; 3], "at 0, 1 s and 3 s");
    assert!(!timed_out(&stack.drain_events()), "not before the deadline");
    elapse_ms(200).await;
    let dead = stack.drain_events();
    let reported = |e: &TransactionEvent| {
        matches!(e, TransactionEvent::Timeout { kind: TxnTimeoutKind::Response, .. })
    };
    assert_eq!(dead.iter().filter(|e| reported(e)).count(), 1);
    elapse_ms(2 * HOLD_MS).await;
    assert!(!timed_out(&stack.drain_events()), "reported once");
    assert_eq!(stack.txn.metrics().active_transactions(), 0);
}

/// The copy draws a 100: the hop is alive, the copies stop, and the INVITE bound
/// replaces Timer B.
#[tokio::test(start_paused = true)]
async fn a_seed_whose_copy_draws_a_100_is_not_reported_dead() {
    let mut stack = first_response_stack().await;
    stack.txn.seed(CALL_REF, vec![unheard()]).await.unwrap();
    elapse_ms(20).await;
    stack.inject(&response_bytes(100, "Trying", "INVITE", BRANCH, CALL_ID, false)).await;
    elapse_ms(HOLD_MS + 1_000).await;
    assert_eq!(requests(&stack.drain_peer()), ["INVITE"], "Timer A stops on the 100");
    assert!(!timed_out(&stack.drain_events()), "past the deadline and past Timer B");
    assert_eq!(stack.txn.metrics().active_transactions(), 1);
}
