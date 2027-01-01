//! A turn that panics as it answers a CANCEL (RFC 3261 §9.2): the consumer was
//! told of the CANCEL once, so its INVITE is answered 487 all the same, and what
//! its transaction holds goes at its bound.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use sip_message::{CustomParser, SipMessage};
use sip_net::{BindUdpOpts, SignalingNetwork};
use sip_net_testkit::{Fate, SendFate, SimulatedSignalingNetwork};
use sip_txn::{TransactionEvent, TransactionLayer};

use crate::common::{
    addr, config, count_responses, elapse_ms, inbound_request, Stack, B2BUA, PEER,
};

const CALL_ID: &str = "cut-cancel@unit";
const BRANCH: &str = "z9hG4bK-cut-cancel";

/// The first datagram opening with `opening` panics as it is sent.
fn first_panics(opening: &'static str) -> SendFate {
    let sent = AtomicUsize::new(0);
    Arc::new(move |_src, _dst, raw| {
        let first = raw.starts_with(opening.as_bytes()) && sent.fetch_add(1, Ordering::SeqCst) == 0;
        assert!(!first, "probe: a send that panics");
        Fate::Deliver
    })
}

/// An INVITE, then its CANCEL, the first answer opening with `opening` panicking.
async fn cancelled(opening: &'static str) -> (Stack, Vec<SipMessage>) {
    let net = SimulatedSignalingNetwork::new(1).with_send_fate(first_panics(opening));
    let endpoint = net.bind_udp(BindUdpOpts::new(addr(B2BUA), 64)).await.expect("binds");
    let peer = net.bind_udp(BindUdpOpts::new(addr(PEER), 64)).await.expect("binds");
    let parser = Arc::new(CustomParser::new());
    let (txn, events) = TransactionLayer::spawn(endpoint, parser, config());
    let stack = Stack { txn, events, peer, net };
    stack.inject(&inbound_request("INVITE", BRANCH, CALL_ID, None)).await;
    elapse_ms(20).await;
    stack.inject(&inbound_request("CANCEL", BRANCH, CALL_ID, None)).await;
    elapse_ms(20).await;
    assert_eq!(stack.txn.metrics().turn_panics(), 1);
    let answers = stack.drain_peer();
    (stack, answers)
}

fn cancels_told(stack: &mut Stack) -> usize {
    let events = stack.drain_events();
    events.iter().filter(|e| matches!(e, TransactionEvent::Cancelled { .. })).count()
}

/// Nothing of the call is left once Timer H ran out.
async fn leaves_nothing(stack: &Stack) {
    elapse_ms(40_000).await;
    assert_eq!(stack.txn.metrics().active_transactions(), 0);
}

#[tokio::test(start_paused = true)]
async fn an_invite_whose_cancels_200_panics_is_still_answered_487() {
    let (mut stack, answers) = cancelled("SIP/2.0 200").await;
    assert_eq!(count_responses(&answers, 487), 1, "the caller's INVITE ends");
    assert_eq!(count_responses(&answers, 200), 1, "and his CANCEL");
    assert_eq!(cancels_told(&mut stack), 1);
    leaves_nothing(&stack).await;
}

#[tokio::test(start_paused = true)]
async fn an_invite_whose_487_panics_is_answered_it_again() {
    let (mut stack, answers) = cancelled("SIP/2.0 487").await;
    assert_eq!(count_responses(&answers, 487), 1, "the caller's INVITE ends");
    assert_eq!(cancels_told(&mut stack), 1);
    leaves_nothing(&stack).await;
}
