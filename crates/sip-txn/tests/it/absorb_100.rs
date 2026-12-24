//! `100 Trying` is
//! a hop-by-hop indicator that MUST NOT reach the app (RFC 3261 §8.1.3.4). It
//! is absorbed after nudging the client txn's state; the next `180` (with a
//! To-tag) is the first event the consumer sees. Pinned for INVITE / BYE /
//! OPTIONS CSeq methods. The 100 to an INVITE the layer holds no transaction
//! for goes up unmatched: another node may hold that INVITE's CANCEL
//! (ADR-0058).

use crate::common;
use call::TxnKind;
use common::*;
use sip_message::SipMessage;
use sip_txn::TransactionEvent;

const TRANSIT_MS: u64 = 5;

async fn assert_absorb_for(cseq_method: &str) {
    let mut stack = Stack::build(TRANSIT_MS, 64, 64).await;
    let call_id = format!("absorb-{cseq_method}@10.0.0.1");

    // 100 Trying — must be absorbed.
    stack
        .inject(&response_bytes(
            100,
            "Trying",
            cseq_method,
            &format!("z9hG4bK-100-{cseq_method}"),
            &call_id,
            false,
        ))
        .await;
    // 180 Ringing (with To-tag) — must be the FIRST event observed.
    stack
        .inject(&response_bytes(
            180,
            "Ringing",
            cseq_method,
            &format!("z9hG4bK-180-{cseq_method}"),
            &call_id,
            true,
        ))
        .await;

    // Auto-advance delivers + processes both packets; the owner quiesces
    // before we wake.
    elapse_ms(TRANSIT_MS * 4).await;

    let events = stack.drain_events();
    assert_eq!(events.len(), 1, "{cseq_method}: only the 180 should surface");
    match &events[0] {
        TransactionEvent::Message { message, .. } => match message.as_ref() {
            SipMessage::Response(r) => {
                assert_eq!(r.status(), 180);
                assert_eq!(r.to().tag(), Some("peer-tag"));
            }
            _ => panic!("expected a response"),
        },
        other => panic!("expected a Message event, got {other:?}"),
    }
}

#[tokio::test(start_paused = true)]
async fn absorbs_100_for_its_own_invite() {
    let mut stack = Stack::build(TRANSIT_MS, 64, 64).await;
    let (branch, call_id) = ("z9hG4bK-own-invite", "absorb-own@10.0.0.1");
    let invite = outbound_request("INVITE", branch);
    stack.txn.send_request(invite, addr(PEER), TxnKind::Invite).await.unwrap();
    stack.inject(&response_bytes(100, "Trying", "INVITE", branch, call_id, false)).await;
    elapse_ms(TRANSIT_MS * 4).await;
    assert!(stack.drain_events().is_empty(), "the client transaction takes its 100");
}

#[tokio::test(start_paused = true)]
async fn a_100_to_an_invite_sent_elsewhere_goes_up_unmatched() {
    let mut stack = Stack::build(TRANSIT_MS, 64, 64).await;
    let (branch, call_id) = ("z9hG4bK-anothers-invite", "elsewhere@10.0.0.1");
    stack.inject(&response_bytes(100, "Trying", "INVITE", branch, call_id, false)).await;
    elapse_ms(TRANSIT_MS * 4).await;

    let events = stack.drain_events();
    let [TransactionEvent::Message { message, matched_client_txn: false, .. }] = &events[..] else {
        panic!("one unmatched message, got {events:?}");
    };
    assert!(matches!(message.as_ref(), SipMessage::Response(r) if r.status() == 100));
}

#[tokio::test(start_paused = true)]
async fn absorbs_100_for_bye_cseq() {
    assert_absorb_for("BYE").await;
}

#[tokio::test(start_paused = true)]
async fn absorbs_100_for_options_cseq() {
    assert_absorb_for("OPTIONS").await;
}
