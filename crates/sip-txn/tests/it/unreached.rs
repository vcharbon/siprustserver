//! A request no connection opens for ends its transaction at once (RFC 3261
//! §17.1.4, §18.4), told as unreachable; one that left waits for its timer.

use crate::common;
use common::*;

use call::{TxnKind, TxnTimeoutKind};
use sip_net::stream::ByteStreams;
use sip_net_testkit::Dial;
use sip_txn::timers::TIMER_B;
use sip_txn::TransactionEvent;
use tokio::io::AsyncWriteExt;

mod by_the_proxy;

const CALLEE: &str = "192.0.2.20:5060";

/// The `Timeout`s among `events`: each its method and kind.
fn timeouts(events: Vec<TransactionEvent>) -> Vec<(String, TxnTimeoutKind)> {
    let told = events.into_iter().filter_map(|event| match event {
        TransactionEvent::Timeout { method, kind, .. } => Some((method.unwrap_or_default(), kind)),
        _ => None,
    });
    told.collect()
}

#[tokio::test(start_paused = true)]
async fn a_request_no_connection_opens_for_times_out_at_once_and_once() {
    for (request, method, kind) in [
        (outbound_reinvite("z9hG4bK-dead-i"), "INVITE", TxnKind::Invite),
        (outbound_request("BYE", "z9hG4bK-dead-b"), "BYE", TxnKind::NonInvite),
    ] {
        let mut stack = Stack::over_connections(CALLEE, config()).await;
        stack.net.streams().set_dial(addr(CALLEE), Dial::Refused);
        stack.txn.send_request(request, addr(CALLEE), kind).await.expect("taken");
        elapse_ms(10).await;
        let told = timeouts(stack.drain_events());
        assert_eq!(told, [(method.to_string(), TxnTimeoutKind::Unreachable)]);
        elapse_ms(2 * TIMER_B + 1_000).await;
        assert!(timeouts(stack.drain_events()).is_empty(), "{method}: told once");
        assert_eq!(stack.txn.metrics().active_transactions(), 0, "{method}");
        assert_eq!(count_requests(&stack.drain_peer(), method), 0, "{method}: never sent");
    }
}

/// More than may wait on a connection being opened: the request refused there
/// was never sent either, and ends as the others do.
#[tokio::test(start_paused = true)]
async fn a_request_refused_while_its_connection_opens_ends_at_once_too() {
    let mut stack = Stack::over_connections(CALLEE, config()).await;
    stack.net.streams().set_dial(addr(CALLEE), Dial::Unanswered);
    let body = "x".repeat(60_000);
    let lines = format!("Content-Type: text/plain\r\nContent-Length: 60000\r\n\r\n{body}");
    for n in 0..5 {
        let bye = outbound_request("BYE", &format!("z9hG4bK-full-{n}"));
        let text = String::from_utf8(bye.image().to_vec()).expect("text");
        let long = request_of(text.replace("Content-Length: 0\r\n\r\n", &lines).as_bytes());
        stack.txn.send_request(long, addr(CALLEE), TxnKind::NonInvite).await.expect("taken");
    }
    elapse_ms(2_000).await;
    let unreachable = ("BYE".to_string(), TxnTimeoutKind::Unreachable);
    assert_eq!(timeouts(stack.drain_events()), vec![unreachable; 5]);
    assert_eq!(stack.txn.metrics().active_transactions(), 0);
}

/// A provisional came on a connection the peer opened while ours to it was
/// still opening: the INVITE is answered, and keeps its transaction when ours
/// never opens.
#[tokio::test(start_paused = true)]
async fn a_request_answered_before_its_connection_failed_is_not_ended() {
    let mut stack = Stack::over_connections(CALLEE, config()).await;
    stack.net.streams().set_dial(addr(CALLEE), Dial::Unanswered);
    let invite = outbound_reinvite("z9hG4bK-early");
    let text = String::from_utf8(invite.image().to_vec()).expect("text");
    stack.txn.send_request(invite, addr(CALLEE), TxnKind::Invite).await.expect("taken");
    elapse_ms(10).await;
    let lines = text.lines().filter(|l| !l.starts_with("INVITE") && !l.starts_with("Max"));
    let lines = lines.collect::<Vec<_>>().join("\r\n");
    let ringing = format!("SIP/2.0 180 Ringing\r\n{}\r\n\r\n", lines.trim_end());
    let from = addr("192.0.2.20:49152");
    let mut theirs = stack.net.streams().connect(from, addr(B2BUA)).await.expect("connects");
    theirs.write_all(ringing.as_bytes()).await.expect("writes");
    elapse_ms(3_000).await;
    let events = stack.drain_events();
    let rang = |e: &TransactionEvent| matches!(e, TransactionEvent::Message { .. });
    assert!(events.iter().any(rang), "{events:?}");
    assert_eq!(timeouts(events), []);
    assert_eq!(stack.txn.metrics().active_transactions(), 1);
}

/// The connection the INVITE left on is lost, and the next request to the peer
/// opens none: the INVITE, which may still be answered, keeps Timer B.
#[tokio::test(start_paused = true)]
async fn a_request_that_left_keeps_its_timer_when_a_later_one_cannot() {
    let mut stack = Stack::over_connections(CALLEE, config()).await;
    let peer = addr(CALLEE);
    let invite = outbound_reinvite("z9hG4bK-left");
    stack.txn.send_request(invite, peer, TxnKind::Invite).await.expect("sent");
    elapse_ms(10).await;
    assert_eq!(count_requests(&stack.drain_peer(), "INVITE"), 1);
    stack.net.streams().reset(addr(B2BUA), peer);
    elapse_ms(10).await;
    stack.net.streams().set_dial(peer, Dial::Refused);
    let bye = outbound_request("BYE", "z9hG4bK-stays");
    stack.txn.send_request(bye, peer, TxnKind::NonInvite).await.expect("taken");
    elapse_ms(10).await;
    let told = timeouts(stack.drain_events());
    assert_eq!(told, [("BYE".to_string(), TxnTimeoutKind::Unreachable)]);
    elapse_ms(TIMER_B).await;
    let told = timeouts(stack.drain_events());
    assert_eq!(told, [("INVITE".to_string(), TxnTimeoutKind::Response)]);
}
