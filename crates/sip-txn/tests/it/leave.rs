//! [`TransactionLayer::leave`]: a layer whose node stops waits until its consumer is done with
//! every message that came on a link, whichever output the message took: the event queue, the
//! lane of the requests that name no call, the keepalive lane, or the backlog of a full queue.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use sip_message::CustomParser;
use sip_net::{
    BindUdpOpts, SendError, SignalingNetwork, UdpEndpoint, UdpEndpointCounters, UdpPacket,
};
use sip_net_testkit::SimulatedSignalingNetwork;
use sip_txn::{TransactionConfig, TransactionEvents, TransactionLayer};
use tokio::task::JoinHandle;

use crate::common::{addr, config, elapse_ms, inbound_request, B2BUA, PEER};

/// An endpoint on a link, its far end writing no more.
struct OnALink(Box<dyn UdpEndpoint>);

#[async_trait]
impl UdpEndpoint for OnALink {
    async fn leave(&self) -> bool {
        true
    }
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
}

struct Leaving {
    txn: TransactionLayer,
    events: TransactionEvents,
    peer: Box<dyn UdpEndpoint>,
}

impl Leaving {
    async fn build() -> Self {
        let net = SimulatedSignalingNetwork::new(1);
        let bound = net.bind_udp(BindUdpOpts::new(addr(B2BUA), 1024)).await.expect("bind");
        let peer = net.bind_udp(BindUdpOpts::new(addr(PEER), 1024)).await.expect("bind");
        let lanes = TransactionConfig {
            udp_queue_max: 16,
            unattributed_lane: Some(4),
            stateless_options: true,
            keepalive_lane: Some(4),
            ..config()
        };
        let parser = Arc::new(CustomParser::new());
        let (txn, events) = TransactionLayer::spawn(Box::new(OnALink(bound)), parser, lanes);
        Self { txn, events, peer }
    }

    /// `method`, naming the call `c1` or none, tagged or not, handed to the layer.
    async fn given(&self, method: &str, id: &str, names_a_call: bool, tag: Option<&str>) {
        let raw = inbound_request(method, &format!("z9hG4bK-{id}"), &format!("{id}@u"), tag);
        let raw = String::from_utf8(raw).expect("utf-8");
        let named = raw.replacen(":5070 SIP/2.0", ":5070;callRef=c1 SIP/2.0", 1);
        let raw = if names_a_call { named } else { raw };
        self.peer.send_to(raw.as_bytes(), addr(B2BUA)).await.expect("sent");
        elapse_ms(3).await;
    }

    fn leaves(&self) -> JoinHandle<bool> {
        let txn = self.txn.clone();
        tokio::spawn(async move { txn.leave().await })
    }
}

/// Long past every look of a layer that leaves.
async fn a_while() {
    elapse_ms(50).await;
}

#[tokio::test(start_paused = true)]
async fn a_layer_leaves_once_its_consumer_is_done_with_a_message_of_any_output() {
    for (method, names_a_call, tag) in
        [("INFO", true, Some("t")), ("INFO", false, Some("t")), ("OPTIONS", false, None)]
    {
        let case = format!("{method}, naming a call: {names_a_call}");
        let mut stack = Leaving::build().await;
        let mut unattributed = stack.events.take_unattributed_lane().expect("a lane");
        let mut keepalive = stack.events.take_keepalive_lane().expect("a lane");
        stack.given(method, "last", names_a_call, tag).await;
        let leaving = stack.leaves();
        a_while().await;
        assert!(!leaving.is_finished(), "{case}: it waits for the consumer");
        let taken = tokio::select! {
            _ = stack.events.recv() => "events",
            _ = unattributed.recv() => "unattributed",
            _ = keepalive.recv() => "keepalive",
        };
        let rides = match (method, names_a_call) {
            ("OPTIONS", _) => "keepalive",
            (_, true) => "events",
            (_, false) => "unattributed",
        };
        assert_eq!(taken, rides, "{case}");
        a_while().await;
        assert!(!leaving.is_finished(), "{case}: it is being handled");
        assert!(stack.events.try_recv().is_err(), "{case}: the consumer asks for the next");
        a_while().await;
        assert!(leaving.is_finished(), "{case}: it is handled");
        assert!(leaving.await.expect("leaves"), "{case}: on a link");
    }
}

/// An INVITE a full queue could not take waits in no output: the layer waits for it all the
/// same.
#[tokio::test(start_paused = true)]
async fn a_layer_leaves_after_the_message_a_full_queue_deferred() {
    let mut stack = Leaving::build().await;
    let room = stack.txn.metrics().event_queue_capacity();
    for i in 0..room {
        stack.given("INFO", &format!("fill-{i}"), true, Some("t")).await;
    }
    stack.given("INVITE", "deferred", false, None).await;
    assert_eq!(stack.txn.metrics().event_queue_deferred(), 1);
    let leaving = stack.leaves();
    for _ in 0..room {
        stack.events.recv().await.expect("queued");
    }
    assert!(stack.events.try_recv().is_err(), "the INVITE is not queued yet");
    elapse_ms(5).await;
    assert!(!leaving.is_finished(), "one is deferred still");
    stack.events.recv().await.expect("the INVITE");
    a_while().await;
    assert!(!leaving.is_finished(), "it is being handled");
    assert!(stack.events.try_recv().is_err());
    a_while().await;
    assert!(leaving.is_finished());
}
