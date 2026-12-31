//! A peer's supervision keeps no loop that serves nobody: its probe, answered
//! between two calls that panic, does not end their run.

use std::sync::Arc;

use sip_message::generators::{generate_response, GenerateResponseOpts};
use sip_message::SipRequest;
use sip_txn::{DeferredBound, InviteClass, InviteRefusals, TransactionConfig};

use crate::common::{config, elapse_ms, inbound_request, Stack};

fn classed(_: &SipRequest) -> InviteClass {
    panic!("probe: a classifier that panics")
}

#[tokio::test(start_paused = true)]
async fn a_probe_between_two_panics_keeps_no_loop_that_only_panics() {
    let refusals = InviteRefusals::new(Arc::new(|req| {
        generate_response(req, 503, "Service Unavailable", &GenerateResponseOpts::default())
    }));
    let config = TransactionConfig {
        invite_refusals: Some(refusals),
        deferred_bound: Some(DeferredBound { normal: 0, emergency: 64, class_of: classed }),
        ..config()
    };
    let stack = Stack::build_with_config(1, 256, config).await;
    for call in 0..32 {
        let (branch, call_id) = (format!("z9hG4bK-c{call}"), format!("call-{call}@unit"));
        stack.inject(&inbound_request("INVITE", &branch, &call_id, None)).await;
        let (branch, call_id) = (format!("z9hG4bK-o{call}"), format!("probe-{call}@unit"));
        stack.inject(&inbound_request("OPTIONS", &branch, &call_id, None)).await;
        stack.inject(b"no message at all").await;
        elapse_ms(10).await;
    }
    assert!(stack.txn.owner_task().is_finished(), "it served no call");
}
