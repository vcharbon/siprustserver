//! A connection this side does not take for a limit of its own is counted as its own.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use sip_clock::Clock;
use sip_mux::{Correlation, EndpointSpec, MuxCore, Role};
use sip_net::stream::{DoorLimits, StreamLimits};
use sip_net::{
    BindError, BindStreamOpts, BindUdpOpts, SignalingNetwork, UdpEndpoint, UndeliveredPacket,
};
use sip_net_testkit::{PeersByAddress, SimulatedSignalingNetwork};

use crate::wire::{called, invite_to_called, RECV};

/// Binds each endpoint over connections, one of each peer's at a time.
struct OneEach(SimulatedSignalingNetwork);

#[async_trait]
impl SignalingNetwork for OneEach {
    async fn bind_udp(&self, opts: BindUdpOpts) -> Result<Box<dyn UdpEndpoint>, BindError> {
        let door = DoorLimits { max_per_peer: 1, ..DoorLimits::DEFAULT };
        let limits = StreamLimits { door, ..StreamLimits::DEFAULT };
        let opts = BindStreamOpts::new(opts).with_limits(limits);
        self.0.bind_stream(opts.secured_by(Arc::new(PeersByAddress))).await
    }

    async fn drain_undeliverable(&self) -> Vec<UndeliveredPacket> {
        self.0.drain_undeliverable().await
    }

    fn transit_delay_ms(&self) -> Option<u64> {
        self.0.transit_delay_ms()
    }

    fn in_flight(&self) -> i64 {
        self.0.in_flight()
    }

    fn bump_in_flight(&self, delta: i64) {
        self.0.bump_in_flight(delta);
    }

    fn queue_depths(&self) -> Vec<(SocketAddr, usize)> {
        self.0.queue_depths()
    }

    async fn await_in_flight(&self, timeout: Duration) {
        self.0.await_in_flight(timeout).await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_connection_past_a_limit_of_this_side_is_counted_as_turned_away() {
    let fabric = OneEach(SimulatedSignalingNetwork::new(1));
    let specs = vec![EndpointSpec { addr: called(), role: Role::Callee }];
    let (correlation, clock) = (Correlation::header("X-Corr"), Clock::test_at(0));
    let core = MuxCore::bind_on(&fabric, specs, correlation, 64, 8, RECV, clock).await;
    let core = core.expect("binds");
    let mut lines = Vec::new();
    for (port, turned_away) in [(5071, 0), (5072, 1), (5073, 2)] {
        let from = format!("192.0.2.9:{port}").parse().expect("an address");
        let opts = BindStreamOpts::new(BindUdpOpts::new(from, 16));
        let line = fabric.0.bind_stream(opts.secured_by(Arc::new(PeersByAddress))).await;
        let line = line.expect("binds");
        let invite = invite_to_called("5550100", "5550100", "one@192.0.2.9", "X-Corr: key\r\n");
        let _ = line.send_to(&invite, called()).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(core.turned_away(), turned_away);
        lines.push(line);
    }
}
