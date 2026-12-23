//! A client INVITE seed bounded by what is left of its first copy's Timer B.

use crate::common;
use common::*;
use sip_txn::{TransactionEvent, TxnSeed};

const CALL_REF: &str = "w0|seed-bound@10.0.0.9|atag";

/// A seed stating what is left of its first copy's Timer B gives up there
/// (RFC 3261 §17.1.1.2), not at the INVITE bound counted from the seed.
#[tokio::test(start_paused = true)]
async fn a_seed_gives_up_at_what_is_left_of_its_timer_b() {
    let mut stack = Stack::build(5, 64, 64).await;
    let seed = TxnSeed::ClientInvite {
        invite: invite_with_cr_lg(CALL_REF, "seed-bound", "z9hG4bK-seed-bound", "b-1"),
        dest: addr(PEER),
        provisional: false,
        cancel: None,
        ack_ahead: None,
        bound_ms: Some(20_000),
    };
    stack.txn.seed(CALL_REF, vec![seed]).await.unwrap();
    let gave_up = |events: &[TransactionEvent]| {
        events.iter().any(|e| matches!(e, TransactionEvent::Timeout { .. }))
    };
    elapse_ms(19_900).await;
    assert!(!gave_up(&stack.drain_events()), "still inside Timer B");
    elapse_ms(200).await;
    assert!(gave_up(&stack.drain_events()), "Timer B ends it");
}
