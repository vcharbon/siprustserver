//! A request that waited in the inbound queue before the layer took it: its
//! event states its datagram's arrival, and a 100 that leaves later states the
//! whole delay since that arrival in its `Timestamp` (RFC 3261 §8.2.6.1). The
//! transaction's timers run from its opening: a queued re-INVITE's 100 leaves
//! at the §17.2.1 bound from there. A datagram with no arrival stamp ages
//! nothing: it is taken as arriving when it is read.
//!
//! The datagram waits in the bound endpoint's own queue: the layer is spawned
//! on it once the wait is over.

use std::sync::Arc;

use sip_clock::Clock;
use sip_message::{CustomParser, SipMessage};
use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint};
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

/// `request`, its arrival stamped on `clock`.
async fn queued(request: &[u8], clock: Clock) -> Queued {
    let net = SimulatedSignalingNetwork::new(TRANSIT);
    let opts = BindUdpOpts::new(addr(B2BUA), 64).with_clock(clock);
    let endpoint = net.bind_udp(opts).await.expect("bind the layer's endpoint");
    let peer = net.bind_udp(BindUdpOpts::new(addr(PEER), 64)).await.expect("bind the peer");
    peer.send_to(request, addr(B2BUA)).await.expect("inject");
    elapse_ms(TRANSIT).await;
    let arrival = Instant::now();
    elapse_ms(QUEUED).await;
    assert_eq!(endpoint.queue_depth(), 1, "the request waits in the queue");
    let config = TransactionConfig::new(Arc::new(IdGen::seeded(0xC0FFEE)));
    let home = Home { endpoint, advertised: None, peers_over: None, realm: None };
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

    /// The `Timestamp` of each 100 the peer has received.
    fn trying_timestamps(&self) -> Vec<String> {
        std::iter::from_fn(|| self.peer.try_recv())
            .filter_map(|p| match sip_message::SipParser::parse(&CustomParser::new(), &p.raw) {
                Ok(SipMessage::Response(r)) if r.status() == 100 => Some(
                    r.raw(sip_message::header::HeaderName::Timestamp).collect::<Vec<_>>().join(","),
                ),
                _ => None,
            })
            .collect()
    }
}

/// An INVITE stating `Timestamp: 54.25`, in a dialog when `to_tag` names it.
fn stamped_invite(call_id: &str, to_tag: Option<&str>) -> Vec<u8> {
    String::from_utf8(inbound_request("INVITE", &format!("z9hG4bK-{call_id}"), call_id, to_tag))
        .expect("utf-8")
        .replace("Content-Length: 0", "Timestamp: 54.25\r\nContent-Length: 0")
        .into_bytes()
}

/// `a` and `b` are the same instant, the stamp's millisecond aside.
fn same_instant(a: Instant, b: Instant) -> bool {
    a.max(b).duration_since(a.min(b)).as_millis() <= 1
}

#[tokio::test(start_paused = true)]
async fn an_invite_states_its_arrival_however_long_it_waited_in_the_queue() {
    let invite = stamped_invite("queued-invite", None);
    let mut layer = queued(&invite, Clock::test_at(1_000_000)).await;
    let stated = layer.stated().await;
    let early = layer.taken.duration_since(stated);
    assert!(same_instant(stated, layer.arrival), "stated {early:?} before it was taken");
}

#[tokio::test(start_paused = true)]
async fn a_100_states_the_delay_since_the_arrival() {
    let invite = stamped_invite("queued-released", None);
    let mut layer = queued(&invite, Clock::test_at(1_000_000)).await;
    let _ = layer.stated().await;
    assert!(layer.txn.release_trying(&request_of(&invite)).await.unwrap(), "the 100 leaves");
    elapse_ms(TRANSIT + 1).await;
    assert_eq!(layer.trying_timestamps(), ["54.25 3.000"]);
}

#[tokio::test(start_paused = true)]
async fn a_queued_reinvites_100_leaves_at_the_bound_from_its_opening() {
    let reinvite = stamped_invite("queued-reinvite", Some("uas-tag"));
    let mut layer = queued(&reinvite, Clock::test_at(1_000_000)).await;
    let _ = layer.stated().await;
    elapse_ms(TRANSIT + TRYING_BOUND - 10).await;
    assert!(layer.trying_timestamps().is_empty(), "no 100 before the bound");
    elapse_ms(20).await;
    assert_eq!(layer.trying_timestamps(), ["54.25 3.200"], "the wait and the bound");
}

/// The endpoint's clock reads before the epoch as the datagram arrives, so
/// its stamp is 0, and past it when the layer takes the datagram.
#[tokio::test(start_paused = true)]
async fn an_unstamped_request_is_taken_as_arriving_when_it_is_read() {
    let invite = stamped_invite("queued-unstamped", None);
    let mut layer = queued(&invite, Clock::test_at(-1_000)).await;
    let stated = layer.stated().await;
    assert!(same_instant(stated, layer.taken), "stated {:?} after", stated - layer.arrival);
}
