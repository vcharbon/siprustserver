//! The owner loop beside one slow poll of its runtime, on real threads: it
//! goes on taking datagrams on the free thread.

use std::sync::Arc;
use std::time::Duration;

use shared_loop::testkit::on_one_of_two_threads;
use sip_message::CustomParser;
use sip_net::{BindUdpOpts, SignalingNetwork};
use sip_net_testkit::{Flood, SimulatedSignalingNetwork};
use sip_txn::TransactionLayer;

use crate::common::*;

/// The datagrams of the flood, several budgets of them, and how many wait at a
/// time.
const FLOOD: u64 = 1_024;
const DEPTH: usize = 64;
/// The owner's first timer tick is behind it and it waits for a datagram.
const UNTIL_IT_WAITS: Duration = Duration::from_millis(20);

/// A slow poll begins as the owner is out of its budget, datagrams waiting in
/// its queue.
#[test]
fn the_owner_goes_on_while_its_thread_is_held() {
    let went_on = on_one_of_two_threads(|busy| async move {
        let net = SimulatedSignalingNetwork::new(1);
        let b2bua = net.bind_udp(BindUdpOpts::new(addr(B2BUA), DEPTH)).await.expect("binds");
        let stray = response_bytes(180, "Ringing", "INVITE", "z9hG4bK-stray", "stray@unit", true);
        let (b2bua, flood) = Flood::over(b2bua, &stray, addr(PEER), FLOOD);
        let layer = TransactionLayer::spawn(b2bua, Arc::new(CustomParser::new()), config());
        tokio::time::sleep(UNTIL_IT_WAITS).await;
        flood.start(DEPTH);
        let taken = flood.clone();
        let went_on = busy.slow_poll(move || taken.taken() == FLOOD).await.expect("it ends");
        drop(layer);
        went_on
    });
    assert!(went_on, "the owner waited out the slow poll");
}
