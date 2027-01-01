//! The log of the messages dropped unanswered because they do not read: a burst
//! from one peer is one line that names the peer, its transport and the rule
//! the message broke, and no byte the peer chose; the burst's end totals it.

use std::net::SocketAddr;

use crate::common;
use common::*;
use observe_testkit::{test_buffer, CapturedEvent, TestLogHandle};
use sip_net::{BindUdpOpts, SignalingNetwork};

const TRANSIT: u64 = 5;
/// Past the quiet that ends a burst.
const QUIET_MS: u64 = 11_000;
const DROPPED: &str = "message dropped unanswered";

/// A BYE whose top Via has a branch that is no token (RFC 3261 §25.1).
fn bye_of_an_unreadable_via(branch: &str) -> Vec<u8> {
    inbound_request("BYE", branch, "unread@10.0.0.1", Some("b2bua-tag"))
}

fn dropped(log: &TestLogHandle) -> Vec<CapturedEvent> {
    log.matching(DROPPED)
}

#[tokio::test(start_paused = true)]
async fn a_burst_one_peer_sends_is_one_line_naming_it_and_no_byte_it_chose() {
    let (_guard, log) = test_buffer();
    let stack = Stack::build(TRANSIT, 64, 1024).await;
    for i in 0..50 {
        stack.inject(&bye_of_an_unreadable_via(&format!("z9hG4bK-chosen@{i}"))).await;
    }
    elapse_ms(2 * TRANSIT + 1).await;
    assert_eq!(stack.txn.metrics().parse_errors(), 50, "each is dropped and counted");

    let lines = dropped(&log);
    assert_eq!(lines.len(), 1, "one line for the burst: {lines:?}");
    assert_eq!(lines[0].level, "WARN");
    for said in [PEER, "transport=UDP", "reason=Strict Via unexpected"] {
        assert!(lines[0].contains(said), "{said}: {}", lines[0].line());
    }

    elapse_ms(QUIET_MS).await;
    let lines = dropped(&log);
    assert_eq!(lines.len(), 2, "the end of the burst: {lines:?}");
    assert!(lines[1].contains("dropped=50"), "{}", lines[1].line());
    assert!(lines.iter().all(|line| !line.contains("chosen")), "{lines:?}");
}

/// A flood from one peer does not take another peer's line.
#[tokio::test(start_paused = true)]
async fn a_second_peer_is_named_during_the_burst_of_the_first() {
    const OTHER: &str = "192.0.2.7:5060";
    let (_guard, log) = test_buffer();
    let stack = Stack::build(TRANSIT, 64, 1024).await;
    let other = stack.net.bind_udp(BindUdpOpts::new(addr(OTHER), 16)).await.expect("binds");
    for i in 0..50 {
        stack.inject(&bye_of_an_unreadable_via(&format!("z9hG4bK@{i}"))).await;
    }
    other.send_to(&bye_of_an_unreadable_via("z9hG4bK@"), addr(B2BUA)).await.expect("sends");
    elapse_ms(2 * TRANSIT + 1).await;

    let lines = dropped(&log);
    assert_eq!(lines.len(), 2, "a line for each peer: {lines:?}");
    assert!(lines[0].contains(PEER) && lines[1].contains(OTHER), "{lines:?}");
}

/// Past the bursts told one by one, the messages of every further peer are one burst
/// together, whose end totals them.
#[tokio::test(start_paused = true)]
async fn the_peers_past_those_told_apart_are_one_line_together() {
    const MORE: usize = 3;
    let (_guard, log) = test_buffer();
    let stack = Stack::build(TRANSIT, 64, 1024).await;
    for i in 0..observe::MAX_KEYS + MORE {
        let at = SocketAddr::from(([192, 0, 2, i as u8], 5060));
        let peer = stack.net.bind_udp(BindUdpOpts::new(at, 16)).await.expect("binds");
        peer.send_to(&bye_of_an_unreadable_via("z9hG4bK@"), addr(B2BUA)).await.expect("sends");
    }
    elapse_ms(2 * TRANSIT + 1).await;
    let lines = dropped(&log);
    assert_eq!(lines.len(), observe::MAX_KEYS + 1, "{:?}", lines.last());

    elapse_ms(QUIET_MS).await;
    let of_the_rest = |line: &&CapturedEvent| line.contains("of a peer past those told apart");
    let rest = dropped(&log).iter().filter(of_the_rest).cloned().collect::<Vec<_>>();
    assert_eq!(rest.len(), 2, "its start and its end: {rest:?}");
    assert!(rest[1].contains(&format!("dropped={MORE}")), "{}", rest[1].line());
}
