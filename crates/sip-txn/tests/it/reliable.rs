//! A layer whose messages come on connections (RFC 3261 §17, §18.2.2): each
//! leaves once, hop by hop, while its transaction still ends on the timers that
//! bound it; an answer goes on the connection its request came in on, whatever
//! port the request's Via names.

use crate::common;
use common::*;

use std::net::SocketAddr;

use call::TxnKind;
use sip_message::SipMessage;
use sip_net::stream::{ByteStream, ByteStreams};
use sip_txn::timers::{TIMER_B, TIMER_H};
use sip_txn::{Reoffer, TransactionConfig, TransactionEvent, TxnSeed};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const CALLEE: &str = "192.0.2.20:5060";

fn timeouts(events: &[TransactionEvent]) -> usize {
    events.iter().filter(|e| matches!(e, TransactionEvent::Timeout { .. })).count()
}

#[tokio::test(start_paused = true)]
async fn a_request_leaves_once_and_times_out_as_over_datagrams() {
    for (request, method, kind) in [
        (outbound_reinvite("z9hG4bK-once-i"), "INVITE", TxnKind::Invite),
        (outbound_request("BYE", "z9hG4bK-once-b"), "BYE", TxnKind::NonInvite),
    ] {
        let mut stack = Stack::over_connections(CALLEE, config()).await;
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
    let mut stack = Stack::over_connections(PEER, config()).await;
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
    let stack = Stack::over_connections(CALLEE, config()).await;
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
    let mut stack = Stack::over_connections(PEER, config()).await;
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
/// answers a request of no call statelessly.
#[tokio::test(start_paused = true)]
async fn a_raw_repeat_and_a_stateless_answer_go_on_the_connection() {
    let mut stack = Stack::over_connections(PEER, config()).await;
    let mut caller = caller(&stack).await;
    invited(&stack, &mut caller, "ok").await;
    let ok = answer(200, "INVITE", "ok");
    stack.txn.send_response(parse_response(&ok), addr(PEER)).await.expect("sent");
    stack.txn.send_raw("ok", ok, addr(PEER)).await.expect("sent");
    assert_eq!(answers(&mut caller).await.matches("SIP/2.0 200 ").count(), 2);

    let info = inbound_request("INFO", "z9hG4bK-gone", "gone", None);
    caller.write_all(&info).await.expect("writes");
    elapse_ms(20).await;
    let gone = parse_response(&answer(481, "INFO", "gone"));
    stack.txn.send_stateless_response(gone, addr(PEER)).await.expect("sent");
    assert!(answers(&mut caller).await.starts_with("SIP/2.0 481 "));
    assert!(stack.drain_peer().is_empty());
    let _ = stack.drain_events();
}

#[tokio::test(start_paused = true)]
async fn an_answer_whose_connection_closed_opens_one_to_where_the_via_listens() {
    let mut stack = Stack::over_connections(PEER, config()).await;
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

/// The address of a caller gone may be the next one's: behind a NAT, or a port
/// used again.
#[tokio::test(start_paused = true)]
async fn an_answer_never_goes_to_the_next_caller_at_its_address() {
    let mut stack = Stack::over_connections(PEER, config()).await;
    let mut first = caller(&stack).await;
    invited(&stack, &mut first, "first").await;
    drop(first);
    elapse_ms(20).await;
    let mut next = caller(&stack).await;
    elapse_ms(20).await;

    let busy = parse_response(&answer(486, "INVITE", "first"));
    stack.txn.send_response(busy, addr(PEER)).await.expect("sent");
    assert_eq!(answers(&mut next).await, "");
    assert_eq!(count_responses(&stack.drain_peer(), 486), 1, "where its Via listens");
    let _ = stack.drain_events();
}

/// Its transaction knows the connection to answer on, and goes once answered.
#[tokio::test(start_paused = true)]
async fn an_out_of_dialog_options_is_answered_on_its_connection_and_forgotten() {
    let config = TransactionConfig { stateless_options: true, ..config() };
    let mut stack = Stack::over_connections(PEER, config).await;
    let mut caller = caller(&stack).await;
    for copy in ["one", "two"] {
        let options = inbound_request("OPTIONS", &format!("z9hG4bK-{copy}"), "probe", None);
        caller.write_all(&options).await.expect("writes");
        elapse_ms(20).await;
        assert_eq!(stack.txn.metrics().active_transactions(), 1);
        let branch = format!("z9hG4bK-{copy}");
        let ok = parse_response(&response_bytes(200, "OK", "OPTIONS", &branch, "probe", true));
        stack.txn.send_response(ok, addr(PEER)).await.expect("sent");
        assert!(answers(&mut caller).await.starts_with("SIP/2.0 200 "));
        assert_eq!(stack.txn.metrics().active_transactions(), 0);
    }
    assert!(stack.drain_peer().is_empty());
    let _ = stack.drain_events();
}

/// A CANCEL that names no INVITE here is its consumer's: it answers it, or
/// rebuilds the INVITE and offers the CANCEL again. Either answer goes on the
/// connection the CANCEL came in on.
#[tokio::test(start_paused = true)]
async fn the_answer_to_a_cancel_of_no_invite_here_goes_on_its_connection() {
    let mut stack = Stack::over_connections(PEER, config()).await;
    let mut caller = caller(&stack).await;
    let cancel = inbound_request("CANCEL", "z9hG4bK-stray", "stray", None);
    caller.write_all(&cancel).await.expect("writes");
    elapse_ms(20).await;
    let none = parse_response(&answer(481, "CANCEL", "stray"));
    stack.txn.send_response(none, addr(PEER)).await.expect("sent");
    assert!(answers(&mut caller).await.starts_with("SIP/2.0 481 "));

    let cancel = inbound_request("CANCEL", "z9hG4bK-again", "again", None);
    caller.write_all(&cancel).await.expect("writes");
    elapse_ms(20).await;
    let invite = request_of(&inbound_request("INVITE", "z9hG4bK-again", "again", None));
    let seed =
        TxnSeed::ServerInvite { request: invite, to_tag: None, provisional: None, leg_id: None };
    stack.txn.seed("again", vec![seed]).await.expect("runs");
    let again = SipMessage::Request(request_of(&cancel));
    assert_eq!(stack.txn.reoffer(again, addr(PEER)).await.expect("runs"), Reoffer::Matched);
    assert!(answers(&mut caller).await.starts_with("SIP/2.0 200 "));
    assert_eq!(count_responses(&stack.drain_peer(), 200), 0);
    let _ = stack.drain_events();
}

/// Both lanes: one connection's messages hold no more places there than in its
/// own queue, or a quarter of the lane where they wait behind the work of calls, so
/// another's still find room.
#[tokio::test(start_paused = true)]
async fn one_connection_never_fills_a_lane() {
    for (method, most) in [("OPTIONS", 32), ("BYE", 16)] {
        let config = TransactionConfig {
            stateless_options: true,
            keepalive_lane: Some(64),
            unattributed_lane: Some(64),
            ..config()
        };
        let mut stack = Stack::over_connections(PEER, config).await;
        let keepalive = stack.events.take_keepalive_lane().expect("a lane");
        let unattributed = stack.events.take_unattributed_lane().expect("a lane");
        let mut lane = if method == "BYE" { unattributed } else { keepalive };
        let to_tag = (method == "BYE").then_some("t");
        let mut busy = caller(&stack).await;
        for n in 0..200 {
            let call = format!("{method}{n}");
            let stray = inbound_request(method, &format!("z9hG4bK-{call}"), &call, to_tag);
            busy.write_all(&stray).await.expect("writes");
        }
        elapse_ms(50).await;
        let from: SocketAddr = "10.0.0.2:49152".parse().expect("an address");
        let mut other = stack.net.streams().connect(from, addr(B2BUA)).await.expect("connects");
        let stray = inbound_request(method, "z9hG4bK-other", "other", to_tag);
        other.write_all(&stray).await.expect("writes");
        elapse_ms(50).await;
        let mut held = 0;
        while lane.try_recv().is_ok() {
            held += 1;
        }
        assert!((most..=most + 2).contains(&held), "{method}: {held}");
        elapse_ms(50).await;
        let is_read_on = lane.try_recv().is_ok();
        assert_eq!(is_read_on, method == "OPTIONS", "the BYEs past their share drew a 503");
        let _ = stack.drain_events();
    }
}
