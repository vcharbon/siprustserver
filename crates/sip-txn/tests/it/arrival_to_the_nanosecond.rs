//! A datagram's arrival is known to the nanosecond: the one read on the far
//! side of a millisecond boundary reads no older than it is, and the delay its
//! 100 states (RFC 3261 §8.2.6.1) counts from there.
//!
//! The clock is stepped by `tokio::time::advance`: a sleep wakes on a whole
//! millisecond alone. One timer at most is due inside a step.

use std::future::{poll_fn, Future};
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use sip_message::CustomParser;
use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint};
use sip_net_testkit::SimulatedSignalingNetwork;
use sip_txn::{Home, TransactionConfig, TransactionEvent, TransactionEvents, TransactionLayer};
use tokio::time::{advance, Instant};

use crate::common::*;

const TRANSIT: u64 = 5;
/// The datagram arrives this long before a millisecond of the bind's ends, and
/// waits until it does.
const QUEUED: Duration = Duration::from_micros(100);

/// A layer that took `invite` [`QUEUED`] after its arrival.
struct Taken {
    txn: TransactionLayer,
    events: TransactionEvents,
    peer: Box<dyn UdpEndpoint>,
    arrival: Instant,
}

async fn taken(invite: &[u8]) -> Taken {
    let net = SimulatedSignalingNetwork::new(TRANSIT);
    let bind = |at| net.bind_udp(BindUdpOpts::new(addr(at), 64));
    let endpoint = bind(B2BUA).await.expect("bind the layer's endpoint");
    let peer = bind(PEER).await.expect("bind the peer");
    peer.send_to(invite, addr(B2BUA)).await.expect("inject");
    tokio::task::yield_now().await;
    advance(Duration::from_millis(TRANSIT + 1) - QUEUED).await;
    while endpoint.queue_depth() == 0 {
        tokio::task::yield_now().await;
    }
    let arrival = Instant::now();
    advance(QUEUED).await;
    let config = TransactionConfig { trying_bound_ms: 200, ..config() };
    let home = Home { endpoint, advertised: None, peers_over: None, realm: None };
    let (txn, events) = TransactionLayer::spawn_on(home, Arc::new(CustomParser::new()), config);
    Taken { txn, events, peer, arrival }
}

/// The output of `work`, no time passing meanwhile: the paused clock moves only
/// when every task waits, and this one never does.
async fn at_once<T>(work: impl Future<Output = T>) -> T {
    let mut work = pin!(work);
    poll_fn(|cx| {
        cx.waker().wake_by_ref();
        work.as_mut().poll(cx)
    })
    .await
}

impl Taken {
    /// The arrival the INVITE's event states.
    async fn stated(&mut self) -> Instant {
        match at_once(self.events.recv()).await {
            Some(TransactionEvent::Message { opened_at, .. }) => opened_at.expect("it opened one"),
            other => panic!("the INVITE's event: {other:?}"),
        }
    }

    /// The `Timestamp` of the 100 of `invite`, sent `after` its arrival.
    async fn trying_sent(mut self, invite: &[u8], after: Duration) -> Vec<String> {
        let _ = self.stated().await;
        advance(after - QUEUED).await;
        let request = request_of(invite);
        assert!(at_once(self.txn.release_trying(&request)).await.unwrap(), "the 100 leaves");
        assert_eq!(self.arrival.elapsed(), after, "sent when the test says");
        elapse_ms(TRANSIT + 2).await;
        trying_timestamps(&*self.peer)
    }
}

#[tokio::test(start_paused = true)]
async fn a_request_read_past_a_millisecond_boundary_is_no_older_than_it_is() {
    let mut layer = taken(&stamped_invite("boundary", None)).await;
    let before_it = layer.arrival - Duration::from_micros(300);
    let stated = layer.stated().await;
    assert!(stated > before_it, "stated {:?} before an earlier instant", before_it - stated);
    assert_eq!(stated, layer.arrival);
}

#[tokio::test(start_paused = true)]
async fn a_100_sent_within_a_millisecond_of_the_arrival_states_no_delay() {
    let invite = stamped_invite("within", None);
    let layer = taken(&invite).await;
    let stated = layer.trying_sent(&invite, Duration::from_micros(500)).await;
    assert_eq!(stated, ["54.25"]);
}

#[tokio::test(start_paused = true)]
async fn a_100_states_the_whole_milliseconds_passed_since_the_arrival() {
    let invite = stamped_invite("past", None);
    let layer = taken(&invite).await;
    let stated = layer.trying_sent(&invite, Duration::from_micros(1_500)).await;
    assert_eq!(stated, ["54.25 0.001"]);
}
