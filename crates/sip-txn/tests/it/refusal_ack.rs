//! RFC 3261 §17.2.1, §14.1 rule 2: the ACK of a non-2xx final to an INVITE
//! moves its server transaction from Completed to Confirmed, after which the
//! TU may initiate its own INVITE on the dialog. A final the TU sends
//! awaiting that ACK has the layer hand the ACK up once and absorb its
//! copies; the ACK of any other non-2xx final ends at its transaction.

use crate::common;

use common::*;
use sip_message::generators::{generate_response, GenerateResponseOpts};
use sip_message::{SipMessage, SipResponse};
use sip_txn::TransactionEvent;

const TRANSIT: u64 = 5;
const BRANCH: &str = "z9hG4bK-refused";
const TAG: &str = "uas-tag";

/// How many requests of `method` `events` hand up.
fn handed_up(events: &[TransactionEvent], method: &str) -> usize {
    events
        .iter()
        .filter(|e| match e {
            TransactionEvent::Message { message, .. } => {
                matches!(message.as_ref(), SipMessage::Request(r) if r.method() == method)
            }
            _ => false,
        })
        .count()
}

/// The re-INVITE on `call_id` handed up, and its refusal `status` under
/// [`TAG`] to send, with where it goes.
async fn reinvite_refusal(
    stack: &mut Stack,
    call_id: &str,
    status: u16,
) -> (SipResponse, std::net::SocketAddr) {
    stack.inject(&inbound_request("INVITE", BRANCH, call_id, Some(TAG))).await;
    elapse_ms(20).await;
    let events = stack.drain_events();
    let (req, src) = events
        .iter()
        .find_map(|e| match e {
            TransactionEvent::Message { message, src, .. } => match message.as_ref() {
                SipMessage::Request(r) if r.method() == "INVITE" => Some((r.clone(), *src)),
                _ => None,
            },
            _ => None,
        })
        .expect("the re-INVITE surfaces");
    let opts = GenerateResponseOpts { to_tag: Some(TAG.to_string()), ..Default::default() };
    (generate_response(&req, status, "Refused", &opts).unwrap(), src)
}

/// The ACK of the refusal `status` that left, and a copy of it, arrive: how
/// many ACKs the layer hands up. Timer G stops on the ACK either way.
async fn acks_handed_up(stack: &mut Stack, call_id: &str, status: u16) -> usize {
    elapse_ms(20).await;
    assert_eq!(count_responses(&stack.drain_peer(), status), 1, "the refusal leaves");
    stack.inject(&inbound_request("ACK", BRANCH, call_id, Some(TAG))).await;
    stack.inject(&inbound_request("ACK", BRANCH, call_id, Some(TAG))).await;
    elapse_ms(20).await;
    let up = handed_up(&stack.drain_events(), "ACK");
    elapse_ms(4_000).await;
    assert_eq!(count_responses(&stack.drain_peer(), status), 0, "Timer G stopped on the ACK");
    up
}

#[tokio::test(start_paused = true)]
async fn a_refusal_sent_awaiting_its_ack_hands_that_ack_up_once() {
    let mut stack = Stack::build(TRANSIT, 64, 64).await;
    let (refusal, src) = reinvite_refusal(&mut stack, "awaits@u", 488).await;
    stack.txn.send_refusal_awaiting_ack(refusal, src).await.unwrap();
    let up = acks_handed_up(&mut stack, "awaits@u", 488).await;
    assert_eq!(up, 1, "the ACK, once; its copy absorbed");
}

#[tokio::test(start_paused = true)]
async fn a_refusal_sent_plainly_absorbs_its_ack() {
    let mut stack = Stack::build(TRANSIT, 64, 64).await;
    let (refusal, src) = reinvite_refusal(&mut stack, "plain@u", 500).await;
    stack.txn.send_response(refusal, src).await.unwrap();
    assert_eq!(acks_handed_up(&mut stack, "plain@u", 500).await, 0, "the ACK is absorbed");
}
