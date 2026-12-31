//! What bounds the turns of the owner loop that panic: each is counted, and a loop
//! that only panics ends, for its process to restart.

use std::sync::Arc;

use sip_message::generators::{generate_response, GenerateResponseOpts};
use sip_message::SipRequest;
use sip_txn::{DeferredBound, InviteClass, InviteRefusals, TransactionConfig};

use crate::common::{config, count_responses, elapse_ms, inbound_request, Stack};

/// The calls in a row that end a loop.
const FATAL: usize = 32;

fn classed(req: &SipRequest) -> InviteClass {
    assert!(!req.call_id().as_str().contains("panics"), "probe: a classifier that panics");
    InviteClass::Emergency
}

async fn judging() -> Stack {
    let refusals = InviteRefusals::new(Arc::new(|req| {
        generate_response(req, 503, "Service Unavailable", &GenerateResponseOpts::default())
    }));
    let bound = DeferredBound { normal: 0, emergency: 64, class_of: classed };
    let config = TransactionConfig {
        invite_refusals: Some(refusals),
        deferred_bound: Some(bound),
        ..config()
    };
    Stack::build_with_config(1, 256, config).await
}

impl Stack {
    /// The INVITEs of `calls` calls of their own, each panicking.
    async fn panics(&self, calls: std::ops::Range<usize>) {
        for call in calls {
            let (branch, call_id) = (format!("z9hG4bK-p{call}"), format!("panics-{call}@unit"));
            self.inject(&inbound_request("INVITE", &branch, &call_id, None)).await;
        }
        elapse_ms(20).await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_loop_whose_every_call_panics_ends_at_the_thirty_second() {
    let stack = judging().await;
    stack.panics(0..FATAL - 1).await;
    assert_eq!(stack.txn.metrics().turn_panics(), FATAL as u64 - 1);
    assert!(!stack.txn.owner_task().is_finished());
    stack.panics(FATAL..FATAL + 1).await;
    assert!(stack.txn.owner_task().is_finished(), "it serves nobody");
}

#[tokio::test(start_paused = true)]
async fn a_call_served_between_and_the_copies_of_one_call_keep_the_loop() {
    let stack = judging().await;
    stack.panics(0..FATAL - 1).await;
    stack.inject(&inbound_request("INVITE", "z9hG4bK-other", "other@unit", None)).await;
    stack.panics(FATAL..2 * FATAL - 1).await;
    for _ in 0..FATAL {
        stack.panics(FATAL..FATAL + 1).await;
    }
    assert!(!stack.txn.owner_task().is_finished());
}

/// A copy of the INVITE refused draws the same refusal, and is judged no more.
#[tokio::test(start_paused = true)]
async fn the_copies_of_a_refused_invite_draw_its_refusal() {
    let stack = judging().await;
    stack.panics(0..1).await;
    assert_eq!(count_responses(&stack.drain_peer(), 503), 1);
    elapse_ms(500).await;
    stack.panics(0..1).await;
    assert_eq!(count_responses(&stack.drain_peer(), 503), 1, "on Timer A's schedule");
    assert_eq!(stack.txn.metrics().active_transactions(), 0);
}
