//! A host that has no descriptor left fails each accept it tries again: attempts, not
//! connections.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use sip_clock::Clock;
use sip_mux::{Correlation, EndpointSpec, MuxCore, Role};
use sip_net::stream::StreamCounters;
use sip_net::{
    BindError, BindUdpOpts, SendError, SignalingNetwork, UdpEndpoint, UdpEndpointCounters,
    UdpPacket, UndeliveredPacket,
};
use sip_net_testkit::SimulatedSignalingNetwork;

use crate::wire::{called, RECV};

/// Endpoints whose every accept failed.
struct NoneLeft(SimulatedSignalingNetwork);

struct FailsToAccept(Arc<dyn UdpEndpoint>);

const ATTEMPTS: u64 = 500;

#[async_trait]
impl UdpEndpoint for FailsToAccept {
    async fn send_to(&self, buf: &[u8], dst: SocketAddr) -> Result<(), SendError> {
        self.0.send_to(buf, dst).await
    }

    async fn recv(&self) -> Option<UdpPacket> {
        self.0.recv().await
    }

    fn try_recv(&self) -> Option<UdpPacket> {
        self.0.try_recv()
    }

    fn local_addr(&self) -> SocketAddr {
        self.0.local_addr()
    }

    fn queue_depth(&self) -> usize {
        self.0.queue_depth()
    }

    fn arrival_age(&self, arrival_ms: u64) -> Duration {
        self.0.arrival_age(arrival_ms)
    }

    fn queue_max(&self) -> usize {
        self.0.queue_max()
    }

    fn counters(&self) -> UdpEndpointCounters {
        self.0.counters()
    }

    #[expect(clippy::field_reassign_with_default, reason = "its other fields are private")]
    fn stream_counters(&self) -> Option<StreamCounters> {
        let mut counted = StreamCounters::default();
        counted.accept_errors = ATTEMPTS;
        Some(counted)
    }
}

#[async_trait]
impl SignalingNetwork for NoneLeft {
    async fn bind_udp(&self, opts: BindUdpOpts) -> Result<Box<dyn UdpEndpoint>, BindError> {
        let bound: Arc<dyn UdpEndpoint> = Arc::from(self.0.bind_udp(opts).await?);
        Ok(Box::new(FailsToAccept(bound)))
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
async fn an_accept_that_fails_is_no_connection_this_side_closed() {
    let specs = vec![EndpointSpec { addr: called(), role: Role::Callee }];
    let fabric = NoneLeft(SimulatedSignalingNetwork::new(1));
    let (correlation, clock) = (Correlation::header("X-Corr"), Clock::test_at(0));
    let core = MuxCore::bind_on(&fabric, specs, correlation, 64, 8, RECV, clock).await;
    assert_eq!(core.expect("binds").turned_away(), 0);
}
