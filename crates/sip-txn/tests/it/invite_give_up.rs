//! RFC 3261 §9.1 / §17.1.1.3 for an INVITE client transaction its TU gives up
//! on: the TU abandons the INVITE with a CANCEL, which may provoke a 487. The
//! transaction is held 64·T1 past its give-up, so the CANCEL still matches it
//! and the 487 is ACKed and handed up, and it reports a timeout once. An
//! unanswered initial INVITE reported at the TU's first-response deadline
//! (ADR-0044) keeps Timer A to Timer B.

use crate::common;
use std::sync::Arc;

use call::{TxnKind, TxnTimeoutKind};
use common::*;
use sip_message::SipMessage;
use sip_txn::timers::TIMER_K;
use sip_txn::{IdGen, TransactionConfig, TransactionEvent};

const BOUND_MS: u64 = 40_000;

async fn stack() -> Stack {
    Stack::build_with_config(
        5,
        64,
        TransactionConfig {
            udp_queue_max: 64,
            id_gen: Arc::new(IdGen::seeded(0xC0FFEE)),
            invite_initial_timeout_ms: BOUND_MS,
            invite_first_response_timeout_ms: 5_000,
            ..common::config()
        },
    )
    .await
}

fn timeouts(events: &[TransactionEvent]) -> Vec<TxnTimeoutKind> {
    events
        .iter()
        .filter_map(|e| match e {
            TransactionEvent::Timeout { kind, .. } => Some(*kind),
            _ => None,
        })
        .collect()
}

/// The `status` finals handed up, with whether the layer matched them.
fn finals(events: &[TransactionEvent], status: u16) -> Vec<bool> {
    events
        .iter()
        .filter_map(|e| match e {
            TransactionEvent::Message { message, matched_client_txn, .. } => {
                match message.as_ref() {
                    SipMessage::Response(r) if r.status() == status => Some(*matched_client_txn),
                    _ => None,
                }
            }
            _ => None,
        })
        .collect()
}

#[tokio::test(start_paused = true)]
async fn a_ringing_invite_that_gave_up_acks_the_487_its_cancel_provokes() {
    let mut stack = stack().await;
    let branch = "z9hG4bK-gave-up-487";
    stack
        .txn
        .send_request(outbound_request("INVITE", branch), addr(PEER), TxnKind::Invite)
        .await
        .unwrap();
    stack
        .inject(&response_bytes(180, "Ringing", "INVITE", branch, "handle-shape-test", true))
        .await;
    elapse_ms(BOUND_MS + 100).await;
    assert_eq!(timeouts(&stack.drain_events()), vec![TxnTimeoutKind::Transaction]);
    let _ = stack.drain_peer();

    stack
        .txn
        .send_request(outbound_request("CANCEL", branch), addr(PEER), TxnKind::Invite)
        .await
        .unwrap();
    elapse_ms(20).await;
    assert_eq!(count_requests(&stack.drain_peer(), "CANCEL"), 1);
    stack.inject(&response_bytes(200, "OK", "CANCEL", branch, "handle-shape-test", true)).await;
    stack
        .inject(&response_bytes(
            487,
            "Request Terminated",
            "INVITE",
            branch,
            "handle-shape-test",
            true,
        ))
        .await;
    elapse_ms(20).await;

    let out = stack.drain_peer();
    assert_eq!(count_requests(&out, "ACK"), 1, "the 487 is ACKed (RFC 3261 §17.1.1.3): {out:?}");
    assert_eq!(count_requests(&out, "CANCEL"), 0, "the CANCEL's answer ends its ladder");
    let events = stack.drain_events();
    assert_eq!(finals(&events, 487), vec![true], "the 487 is handed up as the INVITE's final");
    assert!(timeouts(&events).is_empty());
}

#[tokio::test(start_paused = true)]
async fn an_invite_reported_dead_never_times_out_again() {
    let mut stack = stack().await;
    let branch = "z9hG4bK-gave-up-silent";
    stack
        .txn
        .send_request(outbound_request("INVITE", branch), addr(PEER), TxnKind::Invite)
        .await
        .unwrap();
    elapse_ms(5_100).await;
    assert_eq!(timeouts(&stack.drain_events()), vec![TxnTimeoutKind::Response]);
    let _ = stack.drain_peer();

    // The late provisional stops Timer A and starts no new bound: Timer B
    // ends the transaction unreported.
    stack
        .inject(&response_bytes(180, "Ringing", "INVITE", branch, "handle-shape-test", true))
        .await;
    elapse_ms(BOUND_MS).await;
    let out = stack.drain_peer();
    assert_eq!(count_requests(&out, "INVITE"), 0, "no Timer A re-send past the 1xx: {out:?}");
    assert!(timeouts(&stack.drain_events()).is_empty(), "the hop is reported dead once");
}

#[tokio::test(start_paused = true)]
async fn an_invite_that_gave_up_is_forgotten_64_t1_later() {
    let mut stack = stack().await;
    let branch = "z9hG4bK-gave-up-forgotten";
    stack
        .txn
        .send_request(outbound_request("INVITE", branch), addr(PEER), TxnKind::Invite)
        .await
        .unwrap();
    stack
        .inject(&response_bytes(180, "Ringing", "INVITE", branch, "handle-shape-test", true))
        .await;
    elapse_ms(BOUND_MS + 100).await;
    let _ = stack.drain_events();
    let _ = stack.drain_peer();

    elapse_ms(32_000).await;
    stack
        .inject(&response_bytes(
            487,
            "Request Terminated",
            "INVITE",
            branch,
            "handle-shape-test",
            true,
        ))
        .await;
    elapse_ms(20).await;
    assert_eq!(count_requests(&stack.drain_peer(), "ACK"), 0, "the transaction is gone");
    assert_eq!(finals(&stack.drain_events(), 487), vec![false], "the 487 matches nothing");
}

/// RFC 3261 §9.1: a CANCEL MUST NOT be sent for a request that drew no
/// provisional. The TU's CANCEL on an INVITE reported dead is held, and dies
/// with the transaction at the end of its hold past Timer B.
#[tokio::test(start_paused = true)]
async fn a_cancel_after_an_unanswered_give_up_never_reaches_the_wire() {
    let mut stack = stack().await;
    let branch = "z9hG4bK-gave-up-no-cancel";
    stack
        .txn
        .send_request(outbound_request("INVITE", branch), addr(PEER), TxnKind::Invite)
        .await
        .unwrap();
    elapse_ms(5_100).await;
    assert_eq!(timeouts(&stack.drain_events()), vec![TxnTimeoutKind::Response]);
    let _ = stack.drain_peer();

    stack
        .txn
        .send_request(outbound_request("CANCEL", branch), addr(PEER), TxnKind::Invite)
        .await
        .unwrap();
    elapse_ms(60_000).await;
    assert_eq!(count_requests(&stack.drain_peer(), "CANCEL"), 0, "no CANCEL without a 1xx");
    assert_eq!(stack.txn.metrics().held_cancels_dropped(), 1, "dropped with the transaction");
    assert_eq!(stack.txn.metrics().active_transactions(), 0);
}

/// The same held CANCEL leaves on a late provisional, which makes it
/// matchable (§9.1), and the 487 it provokes is ACKed.
#[tokio::test(start_paused = true)]
async fn a_cancel_held_on_an_unanswered_give_up_leaves_on_a_late_provisional() {
    let mut stack = stack().await;
    let branch = "z9hG4bK-gave-up-late-1xx";
    stack
        .txn
        .send_request(outbound_request("INVITE", branch), addr(PEER), TxnKind::Invite)
        .await
        .unwrap();
    elapse_ms(5_100).await;
    let _ = stack.drain_events();
    stack
        .txn
        .send_request(outbound_request("CANCEL", branch), addr(PEER), TxnKind::Invite)
        .await
        .unwrap();
    elapse_ms(3_000).await;
    let _ = stack.drain_peer();

    stack
        .inject(&response_bytes(180, "Ringing", "INVITE", branch, "handle-shape-test", true))
        .await;
    elapse_ms(20).await;
    assert_eq!(count_requests(&stack.drain_peer(), "CANCEL"), 1, "flushed on the 1xx");
    stack.inject(&response_bytes(200, "OK", "CANCEL", branch, "handle-shape-test", true)).await;
    stack
        .inject(&response_bytes(
            487,
            "Request Terminated",
            "INVITE",
            branch,
            "handle-shape-test",
            true,
        ))
        .await;
    elapse_ms(20).await;
    assert_eq!(count_requests(&stack.drain_peer(), "ACK"), 1, "the 487 is ACKed");
}

/// §9.1's 64·T1 runs from the CANCEL: one the TU sends 31 s after the
/// give-up still meets its transaction, and the 487 1.5 s later is ACKed.
#[tokio::test(start_paused = true)]
async fn the_hold_runs_64_t1_from_the_cancel() {
    let mut stack = stack().await;
    let branch = "z9hG4bK-gave-up-late-cancel";
    stack
        .txn
        .send_request(outbound_request("INVITE", branch), addr(PEER), TxnKind::Invite)
        .await
        .unwrap();
    stack
        .inject(&response_bytes(180, "Ringing", "INVITE", branch, "handle-shape-test", true))
        .await;
    elapse_ms(BOUND_MS + 100).await;
    let _ = stack.drain_events();

    elapse_ms(31_000).await;
    stack
        .txn
        .send_request(outbound_request("CANCEL", branch), addr(PEER), TxnKind::Invite)
        .await
        .unwrap();
    elapse_ms(1_500).await;
    let _ = stack.drain_peer();
    stack
        .inject(&response_bytes(
            487,
            "Request Terminated",
            "INVITE",
            branch,
            "handle-shape-test",
            true,
        ))
        .await;
    elapse_ms(20).await;
    assert_eq!(count_requests(&stack.drain_peer(), "ACK"), 1, "the 487 is ACKed");
    assert_eq!(finals(&stack.drain_events(), 487), vec![true]);
}

/// A given-up INVITE whose call is released takes the old callee's late 2xx:
/// the layer ACKs it and holds the transaction for Timer M from that 2xx
/// (RFC 6026 §7.2) alone — the give-up's hold no longer bounds it.
#[tokio::test(start_paused = true)]
async fn an_orphans_late_2xx_replaces_the_give_up_hold_with_timer_m() {
    let mut stack = stack().await;
    let (call_ref, branch) = ("self|call-gave-up-2xx", "z9hG4bK-gave-up-2xx");
    let invite = invite_with_cr_lg(call_ref, "callid-gave-up-2xx", branch, "b-1");
    stack.txn.send_request(invite, addr(PEER), TxnKind::Invite).await.unwrap();
    stack
        .inject(&response_bytes(180, "Ringing", "INVITE", branch, "callid-gave-up-2xx", true))
        .await;
    elapse_ms(BOUND_MS + 100).await;
    let _ = stack.drain_events();
    stack.txn.cancel_txns_for_call(call_ref).await.unwrap();

    elapse_ms(1_000).await;
    let ok = response_bytes(200, "OK", "INVITE", branch, "callid-gave-up-2xx", true);
    stack.inject(&ok).await;
    elapse_ms(20).await;
    let out = stack.drain_peer();
    assert_eq!(count_requests(&out, "ACK"), 1, "the 2xx is ACKed");
    let bye = request_branch(&out, "BYE").expect("the unheld dialog is ended");
    stack.inject(&response_bytes(200, "OK", "BYE", &bye, "callid-gave-up-2xx", true)).await;
    elapse_ms(TIMER_K + 20).await;
    assert_eq!(stack.txn.metrics().timer_queue_len(), 1, "Timer M is the one timer holding it");
}

/// A provisional after the TU was told the hop is dead swaps in no long bound
/// (ADR-0044): the transaction gives up at Timer B and is forgotten 64·T1
/// later, not at the long INVITE bound.
#[tokio::test(start_paused = true)]
async fn a_provisional_after_the_dead_hop_report_keeps_timer_b() {
    let mut stack = stack().await;
    let branch = "z9hG4bK-reported-then-180";
    stack
        .txn
        .send_request(outbound_request("INVITE", branch), addr(PEER), TxnKind::Invite)
        .await
        .unwrap();
    elapse_ms(5_100).await;
    assert_eq!(timeouts(&stack.drain_events()), vec![TxnTimeoutKind::Response]);
    stack
        .inject(&response_bytes(180, "Ringing", "INVITE", branch, "handle-shape-test", true))
        .await;
    // Timer B at 32 s, then its 64·T1 hold: gone by 64 s; the long bound
    // (40 s) plus that hold would keep it to 72 s.
    elapse_ms(63_000 - 5_100).await;
    assert_eq!(stack.txn.metrics().active_transactions(), 1, "held past Timer B");
    elapse_ms(2_000).await;
    assert_eq!(stack.txn.metrics().active_transactions(), 0, "forgotten 64·T1 after Timer B");
    assert!(timeouts(&stack.drain_events()).is_empty(), "reported once");
}
