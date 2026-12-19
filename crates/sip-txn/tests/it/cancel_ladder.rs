//! The 487 the layer sends on its own for a CANCEL (RFC 3261 §9.2) holds the
//! INVITE server transaction the way a TU's non-2xx final does (§17.2.1): the
//! same datagram repeats on Timer G until the ACK, Timer H bounds it, and the
//! ACK ends the ladder and holds the branch for Timer I.

use crate::common;
use common::*;
use sip_message::SipMessage;
use sip_retransmit::Class;
use sip_txn::timers::TIMER_I;

const TRANSIT: u64 = 5;

fn active(stack: &Stack) -> usize {
    stack.txn.metrics().active_transactions()
}

/// The bytes of every 487 in a drained batch.
fn images_of_487(out: &[SipMessage]) -> Vec<Vec<u8>> {
    out.iter()
        .filter_map(|m| match m {
            SipMessage::Response(r) if r.status() == 487 => Some(r.image().to_vec()),
            _ => None,
        })
        .collect()
}

/// INVITE in, a 180 out, a CANCEL in: the layer answers 200 + 487 itself.
async fn ringing_then_cancelled(stack: &mut Stack, branch: &str, call_id: &str) -> Vec<u8> {
    stack.inject(&inbound_request("INVITE", branch, call_id, None)).await;
    elapse_ms(60).await;
    let ringing = parse_response(&response_bytes(180, "Ringing", "INVITE", branch, call_id, true));
    stack.txn.send_response(ringing, addr(PEER)).await.unwrap();
    elapse_ms(60).await;
    let _ = stack.drain_peer();
    let _ = stack.drain_events();

    stack.inject(&inbound_request("CANCEL", branch, call_id, None)).await;
    elapse_ms(60).await;
    let out = stack.drain_peer();
    assert_eq!(count_responses(&out, 200), 1, "the CANCEL is answered once: {out:?}");
    let sent = images_of_487(&out);
    assert_eq!(sent.len(), 1, "the 487 leaves once: {out:?}");
    let _ = stack.drain_events();
    sent.into_iter().next().unwrap()
}

#[tokio::test(start_paused = true)]
async fn the_layers_own_487_repeats_on_timer_g_until_the_ack() {
    let mut stack = Stack::build(TRANSIT, 64, 64).await;
    let (branch, call_id) = ("z9hG4bK-cxl-ladder", "cxl-ladder");
    let first = ringing_then_cancelled(&mut stack, branch, call_id).await;
    assert_eq!(active(&stack), 1, "Completed on the 487 (Timer G/H)");

    // T1 after the final: the same datagram again.
    elapse_ms(600).await;
    let again = images_of_487(&stack.drain_peer());
    assert_eq!(again.len(), 1, "Timer G re-sends the 487 at T1");
    assert_eq!(again[0], first, "the repeat is the datagram that left");
    assert_eq!(stack.txn.metrics().retransmits(Class::InviteServerFinal), 1);

    // 2×T1 later: once more.
    elapse_ms(1100).await;
    assert_eq!(count_responses(&stack.drain_peer(), 487), 1, "Timer G re-sends at 2×T1");

    stack.inject(&inbound_request("ACK", branch, call_id, Some("peer-tag"))).await;
    elapse_ms(60).await;
    assert_eq!(active(&stack), 1, "the ACK holds the branch in Confirmed");
    elapse_ms(TIMER_I - 100).await;
    assert_eq!(count_responses(&stack.drain_peer(), 487), 0, "no repeat after the ACK");
    elapse_ms(200).await;
    assert_eq!(active(&stack), 0, "Timer I ends the transaction");
    let _ = stack.drain_events();
}

#[tokio::test(start_paused = true)]
async fn an_immediate_ack_leaves_the_487_sent_once() {
    let mut stack = Stack::build(TRANSIT, 64, 64).await;
    let (branch, call_id) = ("z9hG4bK-cxl-acked", "cxl-acked");
    let _ = ringing_then_cancelled(&mut stack, branch, call_id).await;

    stack.inject(&inbound_request("ACK", branch, call_id, Some("peer-tag"))).await;
    elapse_ms(60).await;
    elapse_ms(4_000).await;
    assert_eq!(count_responses(&stack.drain_peer(), 487), 0, "the ACK ended the ladder");
    assert_eq!(stack.txn.metrics().retransmits(Class::InviteServerFinal), 0);
    let _ = stack.drain_events();
}

/// The CANCELs handed to the TU in a drained batch.
fn cancels_handed_up(events: &[sip_txn::TransactionEvent]) -> usize {
    events
        .iter()
        .filter(|e| match e {
            sip_txn::TransactionEvent::Message { message, .. } => {
                matches!(message.as_ref(), SipMessage::Request(r) if r.method() == "CANCEL")
            }
            _ => false,
        })
        .count()
}

/// The To-tags of the CANCEL's answers of `status` in a drained batch.
fn cancel_answer_tags(out: &[SipMessage], status: u16) -> Vec<Option<String>> {
    out.iter()
        .filter_map(|m| match m {
            SipMessage::Response(r)
                if r.status() == status && r.cseq().method().as_str() == "CANCEL" =>
            {
                Some(r.to().tag().map(str::to_string))
            }
            _ => None,
        })
        .collect()
}

/// A request that named the dialog is answered under its own To-tag (RFC
/// 3261 §8.2.6.2): a re-INVITE cancelled before any provisional draws the
/// layer's 200 and 487 under the dialog's tag, and a copy of the CANCEL
/// re-sent past Timer I, its 200 lost, draws that 200 again under it
/// (§17.2.2), never handed to the TU.
#[tokio::test(start_paused = true)]
async fn a_cancelled_in_dialog_invite_is_answered_under_its_own_tag_past_timer_i() {
    let mut stack = Stack::build(TRANSIT, 64, 64).await;
    let (branch, call_id, tag) = ("z9hG4bK-cxl-in-dialog", "cxl-in-dialog", "dlg-tag");
    stack.inject(&inbound_request("INVITE", branch, call_id, Some(tag))).await;
    elapse_ms(60).await;
    let _ = stack.drain_peer();
    let _ = stack.drain_events();

    stack.inject(&inbound_request("CANCEL", branch, call_id, Some(tag))).await;
    elapse_ms(60).await;
    let out = stack.drain_peer();
    assert_eq!(count_responses(&out, 200), 1, "{out:?}");
    assert_eq!(count_responses(&out, 487), 1, "{out:?}");
    for m in &out {
        if let SipMessage::Response(r) = m {
            assert_eq!(r.to().tag(), Some(tag), "answered under the request's own tag: {r:?}");
        }
    }
    let _ = stack.drain_events();

    stack.inject(&inbound_request("ACK", branch, call_id, Some(tag))).await;
    elapse_ms(TIMER_I + 100).await;
    assert_eq!(active(&stack), 0, "Timer I ended the transaction");
    let _ = stack.drain_peer();

    stack.inject(&inbound_request("CANCEL", branch, call_id, Some(tag))).await;
    elapse_ms(60).await;
    let out = stack.drain_peer();
    assert_eq!(cancel_answer_tags(&out, 200), [Some(tag.to_string())], "the 200 again: {out:?}");
    assert_eq!(count_responses(&out, 481), 0, "no second final: {out:?}");
    assert_eq!(cancels_handed_up(&stack.drain_events()), 0, "the copy never reaches the TU");
}

/// A CANCEL's copies, each 200 lost, draw that 200 again until 64·T1 after
/// the CANCEL's first arrival (RFC 3261 §9.2, §17.2.2, ADR-0063 §1): from the
/// INVITE's transaction while it lives, then, past its Timer I, from the record
/// it left. Each 200 carries the 487's tag, no copy reaches the TU, and the
/// copy past 64·T1 is absorbed with nothing sent. The copies arrive 2 s apart,
/// clear of Timer I and of the 64·T1 instant.
#[tokio::test(start_paused = true)]
async fn a_cancel_copied_past_timer_i_draws_its_200_until_64_t1() {
    let mut stack = Stack::build(TRANSIT, 64, 64).await;
    let (branch, call_id) = ("z9hG4bK-cxl-copies", "cxl-copies");
    let terminated = parse_response(&ringing_then_cancelled(&mut stack, branch, call_id).await);
    let tag = terminated.to().tag().map(str::to_string);
    assert!(tag.is_some(), "the 487 carries a To-tag");
    stack.inject(&inbound_request("ACK", branch, call_id, tag.as_deref())).await;
    let cancel = inbound_request("CANCEL", branch, call_id, None);
    let mut since_cancel = 60;
    for copy in 1..=15 {
        elapse_ms(2_000).await;
        since_cancel += 2_000;
        stack.inject(&cancel).await;
        elapse_ms(20).await;
        since_cancel += 20;
        let out = stack.drain_peer();
        let at = since_cancel;
        assert_eq!(
            cancel_answer_tags(&out, 200),
            std::slice::from_ref(&tag),
            "copy {copy} at {at} ms: {out:?}"
        );
        assert_eq!(count_responses(&out, 481), 0, "copy {copy}: no second final: {out:?}");
        assert_eq!(cancels_handed_up(&stack.drain_events()), 0, "copy {copy} reaches no TU");
    }
    assert_eq!(active(&stack), 0, "Timer I ended the INVITE's transaction");

    elapse_ms(64 * 500 - since_cancel + 1_000).await;
    stack.inject(&cancel).await;
    elapse_ms(20).await;
    let out = stack.drain_peer();
    assert!(out.is_empty(), "the copy past 64·T1 draws nothing: {out:?}");
    assert_eq!(cancels_handed_up(&stack.drain_events()), 0, "nor reaches the TU");
}

/// A CANCEL of an INVITE answered 2xx, arriving 20 s into its Accepted
/// transaction, and its copies 2 037 ms apart past Timer L: each draws the
/// 200 under the 2xx's tag, from the Accepted transaction, then from the
/// record it left at Timer L (RFC 3261 §9.2, §17.2.2, RFC 6026 §7.1). None
/// reaches the TU, and the copy past 64·T1 of the CANCEL draws nothing. The
/// copies stay clear of Timer L and of the 64·T1 instant.
#[tokio::test(start_paused = true)]
async fn a_cancel_of_a_2xx_copied_past_timer_l_draws_its_200_until_64_t1() {
    let mut stack = Stack::build(TRANSIT, 64, 64).await;
    let (branch, call_id) = ("z9hG4bK-cxl-2xx", "cxl-2xx");
    let tag = Some("peer-tag".to_string());
    stack.inject(&inbound_request("INVITE", branch, call_id, None)).await;
    elapse_ms(60).await;
    let ok = parse_response(&response_bytes(200, "OK", "INVITE", branch, call_id, true));
    stack.txn.send_response(ok, addr(PEER)).await.unwrap();
    elapse_ms(60).await;
    stack.inject(&inbound_request("ACK", branch, call_id, tag.as_deref())).await;
    elapse_ms(20_000).await;
    let _ = stack.drain_peer();
    let _ = stack.drain_events();
    assert_eq!(active(&stack), 1, "Accepted until Timer L");

    let cancel = inbound_request("CANCEL", branch, call_id, None);
    stack.inject(&cancel).await;
    elapse_ms(37).await;
    let out = stack.drain_peer();
    assert_eq!(
        cancel_answer_tags(&out, 200),
        std::slice::from_ref(&tag),
        "the CANCEL's 200: {out:?}"
    );
    for copy in 1..=14 {
        elapse_ms(2_000).await;
        stack.inject(&cancel).await;
        elapse_ms(37).await;
        let out = stack.drain_peer();
        assert_eq!(
            cancel_answer_tags(&out, 200),
            std::slice::from_ref(&tag),
            "copy {copy}: {out:?}"
        );
        assert_eq!(count_responses(&out, 481), 0, "copy {copy}: no second final: {out:?}");
        assert_eq!(cancels_handed_up(&stack.drain_events()), 0, "copy {copy} reaches no TU");
    }
    assert_eq!(active(&stack), 0, "Timer L ended the INVITE's transaction");

    elapse_ms(4_000).await;
    stack.inject(&cancel).await;
    elapse_ms(37).await;
    let out = stack.drain_peer();
    assert!(out.is_empty(), "the copy past 64·T1 of the CANCEL draws nothing: {out:?}");
    assert_eq!(cancels_handed_up(&stack.drain_events()), 0, "nor reaches the TU");
}
