//! A layer whose messages come on connections (RFC 3261 §17, §18.2.2): each
//! leaves once, hop by hop, while its transaction still ends on the timers that
//! bound it; an answer goes on the connection its request came in on, whatever
//! port the request's Via names.

use crate::common;
use common::*;

use std::net::SocketAddr;
use std::sync::Arc;

use call::TxnKind;
use sip_message::{CustomParser, SipMessage};
use sip_net::stream::{ByteStream, ByteStreams};
use sip_net::{BindStreamOpts, BindUdpOpts, SignalingNetwork, UdpEndpoint};
use sip_net_testkit::SimulatedSignalingNetwork;
use sip_txn::timers::{TIMER_B, TIMER_H};
use sip_txn::{HomeId, TransactionEvent, TransactionLayer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const CALLEE: &str = "192.0.2.20:5060";

async fn listener(net: &SimulatedSignalingNetwork, at: &str) -> Box<dyn UdpEndpoint> {
    let bind = BindUdpOpts::new(addr(at), 1_024);
    net.bind_stream(BindStreamOpts::new(bind)).await.expect("binds")
}

/// The layer under test and the party at `at`, both on connections.
async fn stack_with(at: &str) -> Stack {
    let net = SimulatedSignalingNetwork::new(1);
    let layer = listener(&net, B2BUA).await;
    let (txn, events) = TransactionLayer::spawn(layer, Arc::new(CustomParser::new()), config());
    let peer = listener(&net, at).await;
    Stack { txn, events, peer, net }
}

fn timeouts(events: &[TransactionEvent]) -> usize {
    events.iter().filter(|e| matches!(e, TransactionEvent::Timeout { .. })).count()
}

#[tokio::test(start_paused = true)]
async fn a_request_leaves_once_and_times_out_as_over_datagrams() {
    for (request, method, kind) in [
        (outbound_reinvite("z9hG4bK-once-i"), "INVITE", TxnKind::Invite),
        (outbound_request("BYE", "z9hG4bK-once-b"), "BYE", TxnKind::NonInvite),
    ] {
        let mut stack = stack_with(CALLEE).await;
        stack.txn.send_request(request, addr(CALLEE), kind).await.expect("sent");
        elapse_ms(TIMER_B - 100).await;
        assert_eq!(count_requests(&stack.drain_peer(), method), 1);
        assert_eq!(timeouts(&stack.drain_events()), 0);
        elapse_ms(200).await;
        assert_eq!(timeouts(&stack.drain_events()), 1, "{method}: Timer B or F");
        assert_eq!(count_requests(&stack.drain_peer(), method), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn a_refusal_leaves_once_and_waits_for_its_ack() {
    let mut stack = stack_with(PEER).await;
    stack.inject(&inbound_request("INVITE", "z9hG4bK-busy", "busy@unit", None)).await;
    elapse_ms(20).await;
    let busy =
        parse_response(&response_bytes(486, "Busy", "INVITE", "z9hG4bK-busy", "busy@unit", true));
    stack.txn.send_response(busy, addr(PEER)).await.expect("sent");
    elapse_ms(TIMER_H - 100).await;
    assert_eq!(count_responses(&stack.drain_peer(), 486), 1);
    assert_eq!(stack.txn.metrics().active_transactions(), 1, "Timer H still holds it");
    elapse_ms(200).await;
    assert_eq!(stack.txn.metrics().active_transactions(), 0);
    let _ = stack.drain_events();
}

#[tokio::test(start_paused = true)]
async fn a_cancel_leaves_once() {
    let branch = "z9hG4bK-cancelled";
    let stack = stack_with(CALLEE).await;
    let invite = outbound_reinvite(branch);
    stack.txn.send_request(invite, addr(CALLEE), TxnKind::Invite).await.expect("sent");
    elapse_ms(20).await;
    let raw = String::from_utf8(outbound_reinvite(branch).image().to_vec()).expect("text");
    let cancel = request_of(raw.replace("INVITE", "CANCEL").as_bytes());
    stack.txn.send_request(cancel, addr(CALLEE), TxnKind::NonInvite).await.expect("sent");
    let ringing = raw.lines().filter(|l| !l.starts_with("INVITE") && !l.starts_with("Max"));
    let ringing = format!(
        "SIP/2.0 180 Ringing\r\n{}\r\n\r\n",
        ringing.collect::<Vec<_>>().join("\r\n").trim_end()
    );
    stack.peer.send_to(ringing.as_bytes(), addr(B2BUA)).await.expect("sends");
    elapse_ms(20_000).await;
    assert_eq!(count_requests(&stack.drain_peer(), "CANCEL"), 1);
}

/// What came back on `peer` within a second.
async fn answers(peer: &mut ByteStream) -> String {
    let mut text = Vec::new();
    let second = std::time::Duration::from_secs(1);
    let _ = tokio::time::timeout(second, peer.read_to_end(&mut text)).await;
    String::from_utf8(text).expect("SIP text")
}

/// A caller connected from a port its Via does not name: the Via of its
/// requests names 5555, where it listens, and asks for no `rport`.
async fn caller(stack: &Stack) -> ByteStream {
    let from: SocketAddr = "10.0.0.1:49152".parse().expect("an address");
    stack.net.streams().connect(from, addr(B2BUA)).await.expect("connects")
}

/// The INVITE of `call`, answered 100 by the layer.
async fn invited(stack: &Stack, caller: &mut ByteStream, call: &str) {
    let invite = inbound_request("INVITE", &format!("z9hG4bK-{call}"), call, None);
    caller.write_all(&invite).await.expect("writes");
    let trying = answers(caller).await;
    assert!(trying.starts_with("SIP/2.0 100 "), "{trying}");
    assert_eq!(stack.txn.metrics().active_transactions(), 1);
}

fn answer(status: u16, method: &str, call: &str) -> Vec<u8> {
    response_bytes(status, "Answer", method, &format!("z9hG4bK-{call}"), call, true)
}

#[tokio::test(start_paused = true)]
async fn an_answer_goes_on_the_connection_whatever_port_the_via_names() {
    let mut stack = stack_with(PEER).await;
    let mut caller = caller(&stack).await;
    invited(&stack, &mut caller, "nat").await;

    let ringing = parse_response(&answer(180, "INVITE", "nat"));
    stack.txn.send_response(ringing, addr(PEER)).await.expect("sent");
    assert!(answers(&mut caller).await.starts_with("SIP/2.0 180 "), "the consumer's");

    let cancel = inbound_request("CANCEL", "z9hG4bK-nat", "nat", None);
    caller.write_all(&cancel).await.expect("writes");
    let cancelled = answers(&mut caller).await;
    assert!(cancelled.contains("SIP/2.0 200 ") && cancelled.contains("SIP/2.0 487 "));

    let unread = String::from_utf8(inbound_request("INFO", "z9hG4bK-bad", "bad", None))
        .expect("text")
        .replace("Max-Forwards: 70", "Max-Forwards: abc");
    caller.write_all(unread.as_bytes()).await.expect("writes");
    assert!(answers(&mut caller).await.starts_with("SIP/2.0 400 "), "a refused parse");

    let elsewhere: Vec<SipMessage> = stack.drain_peer();
    assert!(elsewhere.is_empty(), "nothing to the port the Via names: {elsewhere:?}");
    let _ = stack.drain_events();
}

/// The consumer repeats its 200 raw until the ACK (RFC 3261 §13.3.1.4), and
/// answers with no transaction held at the address the layer tells.
#[tokio::test(start_paused = true)]
async fn a_raw_repeat_and_a_stateless_answer_go_on_the_connection() {
    let mut stack = stack_with(PEER).await;
    let mut caller = caller(&stack).await;
    invited(&stack, &mut caller, "ok").await;
    let ok = answer(200, "INVITE", "ok");
    stack.txn.send_response(parse_response(&ok), addr(PEER)).await.expect("sent");
    stack.txn.send_raw("ok", ok, addr(PEER)).await.expect("sent");
    assert_eq!(answers(&mut caller).await.matches("SIP/2.0 200 ").count(), 2);

    let info = request_of(&inbound_request("INFO", "z9hG4bK-gone", "gone", None));
    let from: SocketAddr = "10.0.0.1:49152".parse().expect("an address");
    let to = stack.txn.answered_at(&info, from, HomeId::FIRST);
    let gone = parse_response(&answer(481, "INFO", "gone"));
    stack.txn.send_stateless_response(gone, to).await.expect("sent");
    assert!(answers(&mut caller).await.starts_with("SIP/2.0 481 "));
    assert!(stack.drain_peer().is_empty());
    let _ = stack.drain_events();
}

#[tokio::test(start_paused = true)]
async fn an_answer_whose_connection_closed_opens_one_to_where_the_via_listens() {
    let mut stack = stack_with(PEER).await;
    let mut caller = caller(&stack).await;
    invited(&stack, &mut caller, "closed").await;
    drop(caller);
    elapse_ms(20).await;

    let busy = parse_response(&answer(486, "INVITE", "closed"));
    stack.txn.send_response(busy, addr(PEER)).await.expect("sent");
    elapse_ms(20).await;
    assert_eq!(count_responses(&stack.drain_peer(), 486), 1);
    assert_eq!(stack.txn.metrics().send_errors(), 0);
    let _ = stack.drain_events();
}
