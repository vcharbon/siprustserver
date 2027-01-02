//! A request that waited in the inbound queue before the layer took it: its
//! event states its datagram's arrival, and a 100 that leaves later states the
//! whole delay since that arrival in its `Timestamp` (RFC 3261 §8.2.6.1). The
//! transaction's timers run from its opening: a queued re-INVITE's 100 leaves
//! at the §17.2.1 bound from there. A datagram that states no arrival is
//! taken as arriving when it is read.
//!
//! The datagram waits in the bound endpoint's own queue: the layer is spawned
//! on it once the wait is over.

use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use sip_message::CustomParser;
use sip_net::{
    BindUdpOpts, SendError, SignalingNetwork, UdpEndpoint, UdpEndpointCounters, UdpPacket,
};
use sip_net_testkit::SimulatedSignalingNetwork;
use sip_txn::timers::TRYING_BOUND;
use sip_txn::{
    Home, IdGen, TransactionConfig, TransactionEvent, TransactionEvents, TransactionLayer,
};
use tokio::time::Instant;

use crate::common::*;

const TRANSIT: u64 = 5;
/// How long the request waits in the queue.
const QUEUED: u64 = 3_000;

/// A layer that took `request` once it had waited [`QUEUED`] in its inbound
/// queue.
struct Queued {
    txn: TransactionLayer,
    events: TransactionEvents,
    peer: Box<dyn UdpEndpoint>,
    arrival: Instant,
    taken: Instant,
}

/// An endpoint that dates nothing it receives.
struct Undated(Box<dyn UdpEndpoint>);

#[async_trait]
impl UdpEndpoint for Undated {
    async fn send_to(&self, buf: &[u8], dst: SocketAddr) -> Result<(), SendError> {
        self.0.send_to(buf, dst).await
    }
    async fn recv(&self) -> Option<UdpPacket> {
        self.0.recv().await.map(|packet| UdpPacket { arrived: None, ..packet })
    }
    fn try_recv(&self) -> Option<UdpPacket> {
        self.0.try_recv().map(|packet| UdpPacket { arrived: None, ..packet })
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

async fn queued(request: &[u8]) -> Queued {
    queued_on(request, |endpoint| endpoint).await
}

/// `request`, read by the layer on what `read_on` makes of the bound endpoint.
async fn queued_on(
    request: &[u8],
    read_on: impl Fn(Box<dyn UdpEndpoint>) -> Box<dyn UdpEndpoint>,
) -> Queued {
    let net = SimulatedSignalingNetwork::new(TRANSIT);
    let opts = BindUdpOpts::new(addr(B2BUA), 64);
    let endpoint = net.bind_udp(opts).await.expect("bind the layer's endpoint");
    let peer = net.bind_udp(BindUdpOpts::new(addr(PEER), 64)).await.expect("bind the peer");
    peer.send_to(request, addr(B2BUA)).await.expect("inject");
    elapse_ms(TRANSIT).await;
    let arrival = Instant::now();
    elapse_ms(QUEUED).await;
    assert_eq!(endpoint.queue_depth(), 1, "the request waits in the queue");
    let config = TransactionConfig::new(Arc::new(IdGen::seeded(0xC0FFEE)));
    let home =
        Home { endpoint: read_on(endpoint), advertised: None, peers_over: None, realm: None };
    let (txn, events) = TransactionLayer::spawn_on(home, Arc::new(CustomParser::new()), config);
    Queued { txn, events, peer, arrival, taken: Instant::now() }
}

impl Queued {
    /// The instant the request's event states.
    async fn stated(&mut self) -> Instant {
        match self.events.recv().await {
            Some(TransactionEvent::Message { opened_at, .. }) => opened_at.expect("it opened one"),
            other => panic!("the request's event: {other:?}"),
        }
    }
}

#[tokio::test(start_paused = true)]
async fn an_invite_states_its_arrival_however_long_it_waited_in_the_queue() {
    let invite = stamped_invite("queued-invite", None);
    let mut layer = queued(&invite).await;
    let stated = layer.stated().await;
    assert_eq!(stated, layer.arrival);
}

#[tokio::test(start_paused = true)]
async fn a_100_states_the_delay_since_the_arrival() {
    let invite = stamped_invite("queued-released", None);
    let mut layer = queued(&invite).await;
    let _ = layer.stated().await;
    assert!(layer.txn.release_trying(&request_of(&invite)).await.unwrap(), "the 100 leaves");
    elapse_ms(TRANSIT + 1).await;
    assert_eq!(trying_timestamps(&*layer.peer), ["54.25 3.000"]);
}

#[tokio::test(start_paused = true)]
async fn a_queued_reinvites_100_leaves_at_the_bound_from_its_opening() {
    let reinvite = stamped_invite("queued-reinvite", Some("uas-tag"));
    let mut layer = queued(&reinvite).await;
    let _ = layer.stated().await;
    elapse_ms(TRANSIT + TRYING_BOUND - 10).await;
    assert!(trying_timestamps(&*layer.peer).is_empty(), "no 100 before the bound");
    elapse_ms(20).await;
    assert_eq!(trying_timestamps(&*layer.peer), ["54.25 3.200"], "the wait and the bound");
}

#[tokio::test(start_paused = true)]
async fn an_undated_request_is_taken_as_arriving_when_it_is_read() {
    let invite = stamped_invite("queued-undated", None);
    let mut layer = queued_on(&invite, |endpoint| Box::new(Undated(endpoint))).await;
    assert_eq!(layer.stated().await, layer.taken);
}
