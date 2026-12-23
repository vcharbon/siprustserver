//! A flood that holds the first home's inbound queue non-empty never starves
//! the second: a request arriving on the second home while the flood lasts is
//! taken before the flood ends, and before the first home has yielded more
//! than [`COOP_BUDGET`] of the flood's datagrams past its arrival.
//!
//! The flood holds the paused runtime busy, so the clock moves only where the
//! test advances it, and the test waits by yielding: each yield lets the
//! owner run one poll, and the one after a send lets the fabric start the
//! datagram's transit before the clock is advanced past it.

use std::sync::Mutex;

use sip_net_testkit::{Flood, SimulatedSignalingNetwork};

use super::*;
use crate::common::{addr, elapse_ms};

/// The party whose stray responses flood the first home, outside the
/// recorded fabric.
const FLOODER: &str = "203.0.113.9:5060";
/// The copies of the flood: far more than the call on the second home needs.
const FLOOD: u64 = 4_096;
/// The depth the flood holds the first home's queue at.
const DEPTH: usize = 64;
/// Tokio's cooperative budget: the ready operations one task poll completes
/// before its next ready one returns pending.
const COOP_BUDGET: u64 = 128;

#[tokio::test(start_paused = true)]
async fn a_flood_on_the_first_home_never_starves_a_request_on_the_second() {
    let stray = peer_response(180, "Ringing", "INVITE", ("z9hG4bK-stray", "stray@203.0.113.9"));
    let stray = stray.replace('\n', "\r\n");
    let flooding = Mutex::new(None);
    let over = |first| {
        let (first, flood) = Flood::over(first, stray.as_bytes(), addr(FLOODER), FLOOD);
        *flooding.lock().unwrap() = Some(flood);
        first
    };
    let net = SimulatedSignalingNetwork::new(TRANSIT)
        .datagrams_only("it counts the owner's polls from the arrival on a socket");
    let harness = Harness::with_simulated_network("homes-flooded-first", net);
    let mut node = Node::spawn_over(harness, config(), over).await;
    let flood = flooding.lock().unwrap().take().expect("the first home is flooded");

    flood.start(DEPTH);
    while flood.taken() == 0 {
        tokio::task::yield_now().await;
    }
    let call = ("z9hG4bK-in-flooded", "in-flooded@198.51.100.10");
    node.send(SECOND, &peer_request("INVITE", SECOND, call, None)).await;
    tokio::task::yield_now().await;
    tokio::time::advance(std::time::Duration::from_millis(TRANSIT)).await;
    let arrived_at = flood.taken();
    let taken_at = loop {
        let on_second = node.handed_up().into_iter().any(|(home, _)| home == ON_SECOND);
        if on_second || !flood.lasts() {
            break flood.taken();
        }
        tokio::task::yield_now().await;
    };
    assert!(
        taken_at <= arrived_at + COOP_BUDGET && taken_at < FLOOD,
        "the INVITE is taken while the flood lasts (at {taken_at}, arrived at {arrived_at})"
    );

    while flood.lasts() {
        tokio::task::yield_now().await;
    }
    let _ = node.events();
    node.txn.send_response(node_response(486, "Busy Here", call), addr(PEER)).await.unwrap();
    elapse_ms(20).await;
    let out = node.received();
    assert_eq!(wire_of(&out), ["486 INVITE"]);
    assert_all_from_second(&out);
    node.send(SECOND, &peer_request("ACK", SECOND, call, Some("node"))).await;
    elapse_ms(20).await;
    let _ = node.events();
    node.finish().await;
}
