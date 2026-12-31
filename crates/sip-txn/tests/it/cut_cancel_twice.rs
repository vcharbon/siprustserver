//! The 200 of a CANCEL panics as the turn sends it, and again as the turn cut
//! short is settled (RFC 3261 §9.2): the consumer was told of the CANCEL, so
//! its next copy draws the 200 and is told to nobody.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use sip_message::CustomParser;
use sip_net::{BindUdpOpts, SignalingNetwork};
use sip_net_testkit::{Fate, SimulatedSignalingNetwork};
use sip_txn::{TransactionEvent, TransactionLayer};

use crate::common::{
    addr, config, count_responses, elapse_ms, inbound_request, Stack, B2BUA, PEER,
};

const CALL_ID: &str = "cut-cancel-twice@unit";
const BRANCH: &str = "z9hG4bK-cut-cancel-twice";

#[tokio::test(start_paused = true)]
async fn a_copy_of_a_cancel_whose_200_panicked_twice_is_told_to_nobody() {
    let sent = Arc::new(AtomicUsize::new(0));
    let met = sent.clone();
    let net = SimulatedSignalingNetwork::new(1).with_send_fate(Arc::new(move |_, _, raw| {
        let panics = raw.starts_with(b"SIP/2.0 200") && met.fetch_add(1, Ordering::SeqCst) < 2;
        assert!(!panics, "probe: a send that panics");
        Fate::Deliver
    }));
    let endpoint = net.bind_udp(BindUdpOpts::new(addr(B2BUA), 64)).await.expect("binds");
    let peer = net.bind_udp(BindUdpOpts::new(addr(PEER), 64)).await.expect("binds");
    let (txn, events) = TransactionLayer::spawn(endpoint, Arc::new(CustomParser::new()), config());
    let mut stack = Stack { txn, events, peer, net };
    stack.inject(&inbound_request("INVITE", BRANCH, CALL_ID, None)).await;
    elapse_ms(20).await;
    let cancel = inbound_request("CANCEL", BRANCH, CALL_ID, None);
    stack.inject(&cancel).await;
    elapse_ms(500).await;
    assert_eq!(sent.load(Ordering::SeqCst), 2, "the turn's 200 and its settlement's");
    assert_eq!(count_responses(&stack.drain_peer(), 200), 0);

    stack.inject(&cancel).await;
    elapse_ms(20).await;
    assert_eq!(count_responses(&stack.drain_peer(), 200), 1, "the copy draws the 200");
    let events = stack.drain_events();
    let told = events.iter().filter(|e| matches!(e, TransactionEvent::Cancelled { .. })).count();
    assert_eq!(told, 1, "the consumer is told of the CANCEL once");
}
