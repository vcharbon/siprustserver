//! The arrival a call's datagram states is the one the mux's own socket
//! states, whatever it waited since; none where the socket states none.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use sip_mux::{CallRouting, Correlation, EndpointSpec, MuxCore, Role};
use sip_net::{
    BindError, BindUdpOpts, SendError, SignalingNetwork, UdpEndpoint, UdpEndpointCounters,
    UdpPacket, UndeliveredPacket,
};
use sip_net_testkit::SimulatedSignalingNetwork;
use tokio::time::Instant;

use crate::wire::{called, invite_to_called, sut, RECV};

/// A fabric whose endpoints state one arrival for every datagram.
struct Dated(Arc<SimulatedSignalingNetwork>, Option<Instant>);

struct DatedEndpoint(Box<dyn UdpEndpoint>, Option<Instant>);

#[async_trait]
impl UdpEndpoint for DatedEndpoint {
    async fn send_to(&self, buf: &[u8], dst: SocketAddr) -> Result<(), SendError> {
        self.0.send_to(buf, dst).await
    }

    async fn recv(&self) -> Option<UdpPacket> {
        self.0.recv().await.map(|packet| UdpPacket { arrived: self.1, ..packet })
    }

    fn try_recv(&self) -> Option<UdpPacket> {
        self.0.try_recv().map(|packet| UdpPacket { arrived: self.1, ..packet })
    }

    fn local_addr(&self) -> SocketAddr {
        self.0.local_addr()
    }

    fn queue_depth(&self) -> usize {
        self.0.queue_depth()
    }

    fn queue_max(&self) -> usize {
        self.0.queue_max()
    }

    fn counters(&self) -> UdpEndpointCounters {
        self.0.counters()
    }
}

#[async_trait]
impl SignalingNetwork for Dated {
    async fn bind_udp(&self, opts: BindUdpOpts) -> Result<Box<dyn UdpEndpoint>, BindError> {
        Ok(Box::new(DatedEndpoint(self.0.bind_udp(opts).await?, self.1)))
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

/// The arrival a call's datagram states over a mux whose socket states `arrived`.
async fn stated_to_the_call(arrived: Option<Instant>) -> Option<Instant> {
    let fabric = Arc::new(SimulatedSignalingNetwork::new(1));
    let specs = vec![EndpointSpec { addr: called(), role: Role::Callee }];
    let dated = Dated(fabric.clone(), arrived);
    let core = MuxCore::bind_on(&dated, specs, Correlation::ruri_user(), 64, 8, RECV).await;
    let call = core.expect("binds").network(CallRouting::new("5550306").leg(called(), "5550306"));
    let bob = call.bind_udp(BindUdpOpts::new(called(), 16)).await.unwrap();
    let alice = fabric.bind_udp(BindUdpOpts::new(sut(), 64)).await.unwrap();
    let invite = invite_to_called("5550306", "5550306", "dated@192.0.2.1", "");
    alice.send_to(&invite, called()).await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    bob.try_recv().expect("the INVITE waits").arrived
}

#[tokio::test(start_paused = true)]
async fn a_datagram_states_the_arrival_its_socket_states() {
    let arrived = Instant::now();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(stated_to_the_call(Some(arrived)).await, Some(arrived));
}

#[tokio::test(start_paused = true)]
async fn a_datagram_of_a_socket_that_dates_nothing_states_no_arrival() {
    assert_eq!(stated_to_the_call(None).await, None);
}
