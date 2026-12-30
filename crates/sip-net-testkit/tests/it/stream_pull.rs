//! A consumer pulls from its connections: each is read as far as its messages
//! are taken, in turn with the others, and nothing it sent is lost.

use std::net::SocketAddr;
use std::time::Duration;

use sip_clock::testkit::advance_settled;
use sip_net::stream::{ByteStream, ByteStreams, CloseReason};
use sip_net::{
    BindStreamOpts, BindUdpOpts, SignalingNetwork, StreamCounters, StreamLimits, UdpEndpoint,
};
use sip_net_testkit::SimulatedSignalingNetwork;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const MS: Duration = Duration::from_millis(1);
const LIMITS: StreamLimits = StreamLimits {
    max_message: 4_096,
    message_within: Duration::from_secs(5),
    max_queued: 3,
    max_queued_bytes: 5_000,
    unread_within: Duration::from_secs(8),
    max_unwritten: 131_072,
    write_within: Duration::from_secs(10),
    connect_within: Duration::from_millis(1_500),
    secured_within: Duration::from_secs(5),
    max_securing: 256,
    ..StreamLimits::DEFAULT
};
const LISTENER: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 2)), 5060);

/// A listener, and the network its peers connect over.
struct Pulled {
    net: SimulatedSignalingNetwork,
    listener: Box<dyn UdpEndpoint>,
}

impl Pulled {
    /// `queue_max` messages wait at most, all connections together.
    async fn of(queue_max: usize) -> Self {
        let net = SimulatedSignalingNetwork::new(10);
        let bind = BindUdpOpts::new(LISTENER, queue_max);
        let opts = BindStreamOpts::new(bind).with_limits(LIMITS);
        let listener = net.bind_stream(opts).await.expect("binds");
        Self { net, listener }
    }

    async fn peer(&self, last: u8) -> ByteStream {
        let from = SocketAddr::from(([198, 51, 100, last], 5060));
        self.net.streams().connect(from, LISTENER).await.expect("connects")
    }

    fn counts(&self) -> StreamCounters {
        self.listener.stream_counters().expect("a stream endpoint")
    }

    /// The names of the next `count` messages, taken now.
    async fn taken(&self, count: usize) -> Vec<String> {
        let mut names = Vec::new();
        for _ in 0..count {
            let next = tokio::time::timeout(100 * MS, self.listener.recv()).await;
            let packet = next.expect("a message waits").expect("the endpoint is open");
            names.push(name_of(&packet.raw));
        }
        names
    }
}

/// A MESSAGE to `name` with a body of `len` bytes.
fn message(name: &str, len: usize) -> Vec<u8> {
    let body = "b".repeat(len);
    format!("MESSAGE sip:{name}@192.0.2.2 SIP/2.0\r\nContent-Length: {len}\r\n\r\n{body}").into()
}

fn name_of(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw);
    let name = text.split(':').nth(1).and_then(|rest| rest.split('@').next());
    name.expect("a MESSAGE of this file").to_string()
}

async fn send(peer: &mut ByteStream, names: &[&str]) {
    let burst: Vec<u8> = names.iter().flat_map(|name| message(name, 0)).collect();
    peer.write_all(&burst).await.expect("writes");
    advance_settled(20 * MS).await;
}

#[tokio::test(start_paused = true)]
async fn a_connection_past_its_places_is_not_read_and_loses_nothing() {
    let pulled = Pulled::of(64).await;
    let (mut busy, mut quiet) = (pulled.peer(1).await, pulled.peer(2).await);
    send(&mut busy, &["b0", "b1", "b2", "b3", "b4", "b5"]).await;
    assert_eq!((pulled.listener.queue_depth(), pulled.counts().unread), (3, 1));
    send(&mut quiet, &["q0"]).await;
    assert_eq!((pulled.listener.queue_depth(), pulled.counts().unread), (4, 1));
    assert_eq!(pulled.taken(7).await, ["b0", "q0", "b1", "b2", "b3", "b4", "b5"]);
    assert_eq!((pulled.counts().unread, pulled.counts().open), (0, 2));
}

#[tokio::test(start_paused = true)]
async fn the_connections_are_taken_in_turn_one_message_each() {
    let pulled = Pulled::of(64).await;
    let (mut one, mut two, mut three) =
        (pulled.peer(1).await, pulled.peer(2).await, pulled.peer(3).await);
    send(&mut one, &["a0", "a1", "a2"]).await;
    send(&mut two, &["b0"]).await;
    send(&mut three, &["c0", "c1"]).await;
    assert_eq!(pulled.taken(6).await, ["a0", "b0", "c0", "a1", "c1", "a2"]);
}

#[tokio::test(start_paused = true)]
async fn a_connection_unread_too_long_is_closed_and_what_it_had_queued_is_kept() {
    let pulled = Pulled::of(64).await;
    let mut peer = pulled.peer(1).await;
    send(&mut peer, &["m0", "m1", "m2", "m3"]).await;
    advance_settled(LIMITS.unread_within - 21 * MS).await;
    assert_eq!((pulled.counts().unread, pulled.counts().open), (1, 1));
    advance_settled(21 * MS).await;
    let counts = pulled.counts();
    assert_eq!((counts.unread, counts.open, counts.closed(CloseReason::InboundFull)), (0, 0, 1));
    assert_eq!(counts.unread_ms, 8_000);
    assert_eq!(pulled.listener.counters().tail_dropped, 1);
    assert_eq!(pulled.taken(3).await, ["m0", "m1", "m2"]);
}

#[tokio::test(start_paused = true)]
async fn the_time_a_connection_goes_unread_is_not_its_messages() {
    let pulled = Pulled::of(64).await;
    let mut peer = pulled.peer(1).await;
    let last = message("m4", 0);
    let (head, tail) = last.split_at(20);
    let burst: Vec<u8> = ["m0", "m1", "m2", "m3"].iter().flat_map(|n| message(n, 0)).collect();
    peer.write_all(&[&burst[..], head].concat()).await.expect("writes");
    advance_settled(7_000 * MS).await;
    assert_eq!(pulled.taken(1).await, ["m0"]);
    advance_settled(4_000 * MS).await;
    peer.write_all(tail).await.expect("writes");
    assert_eq!(pulled.taken(4).await, ["m1", "m2", "m3", "m4"]);
}

#[tokio::test(start_paused = true)]
async fn the_bytes_that_wait_are_bounded_and_a_longer_message_enters_alone() {
    let pulled = Pulled::of(64).await;
    let mut peer = pulled.peer(1).await;
    for name in ["m0", "m1"] {
        peer.write_all(&message(name, 3_000)).await.expect("writes");
    }
    advance_settled(20 * MS).await;
    assert_eq!((pulled.listener.queue_depth(), pulled.counts().unread), (1, 1));
    assert_eq!(pulled.taken(2).await, ["m0", "m1"]);

    let net = SimulatedSignalingNetwork::new(10);
    let limits = StreamLimits { max_queued_bytes: 100, ..LIMITS };
    let opts = BindStreamOpts::new(BindUdpOpts::new(LISTENER, 64)).with_limits(limits);
    let pulled = Pulled { listener: net.bind_stream(opts).await.expect("binds"), net };
    pulled.peer(1).await.write_all(&message("long", 3_000)).await.expect("writes");
    assert_eq!(pulled.taken(1).await, ["long"]);
}

#[tokio::test(start_paused = true)]
async fn the_endpoints_places_go_to_the_connections_in_the_order_they_asked() {
    let pulled = Pulled::of(2).await;
    let mut peers = Vec::new();
    for (last, names) in [(1, &["a0", "a1", "a2"][..]), (2, &["b0"]), (3, &["c0"])] {
        let mut peer = pulled.peer(last).await;
        send(&mut peer, names).await;
        peers.push(peer);
    }
    assert_eq!((pulled.listener.queue_depth(), pulled.counts().unread), (2, 3));
    assert_eq!(pulled.taken(5).await, ["a0", "a1", "a2", "b0", "c0"]);
}

/// What waits unread is out of the queue's sight: each message that entered
/// while its connection was behind tells since when, the last ones too. The
/// queue's own delay stays that of the message taken next.
#[tokio::test(start_paused = true)]
async fn a_message_tells_how_long_its_connection_has_been_behind() {
    let pulled = Pulled::of(64).await;
    let mut peer = pulled.peer(1).await;
    let names: Vec<String> = (0..30).map(|n| format!("m{n}")).collect();
    let burst: Vec<u8> = names.iter().flat_map(|name| message(name, 500)).collect();
    peer.write_all(&burst).await.expect("writes");
    advance_settled(10 * MS).await;
    for taken in 0..30 {
        let next = pulled.listener.queue_wait();
        assert!(next <= 40 * MS, "only what is queued: {next:?}");
        let message = pulled.listener.recv().await.expect("a message");
        let entered_behind = taken as usize >= LIMITS.max_queued;
        let behind = if entered_behind { 10 * MS * taken } else { Duration::ZERO };
        assert_eq!(Duration::from_millis(message.behind_ms.into()), behind, "message {taken}");
        advance_settled(10 * MS).await;
    }
    assert_eq!(pulled.listener.queue_wait(), Duration::ZERO);
    send(&mut peer, &["later"]).await;
    let caught_up = pulled.listener.recv().await.expect("a message");
    assert_eq!(caught_up.behind_ms, 0);
}

/// A message keeps its place while its taker holds it, and a copy of it does not.
#[tokio::test(start_paused = true)]
async fn a_place_is_given_back_once_the_message_is_dropped_whatever_copies_remain() {
    let pulled = Pulled::of(64).await;
    let mut peer = pulled.peer(1).await;
    send(&mut peer, &["m0", "m1", "m2", "m3"]).await;
    let first = pulled.listener.recv().await.expect("a message");
    let (copy, shared) = (first.clone(), first.queued.share());
    advance_settled(20 * MS).await;
    assert_eq!((pulled.listener.queue_depth(), pulled.counts().unread), (2, 1));
    drop(first);
    advance_settled(20 * MS).await;
    assert_eq!(pulled.listener.queue_depth(), 2, "shared: held still");
    drop(shared);
    advance_settled(20 * MS).await;
    assert_eq!((pulled.listener.queue_depth(), pulled.counts().unread), (3, 0));
    drop(copy);
}

#[tokio::test(start_paused = true)]
async fn an_endpoint_dropped_ends_a_connection_it_does_not_read() {
    let pulled = Pulled::of(64).await;
    let mut peer = pulled.peer(1).await;
    send(&mut peer, &["m0", "m1", "m2", "m3", "m4"]).await;
    assert_eq!(pulled.counts().unread, 1);
    drop(pulled.listener);
    let mut rest = Vec::new();
    let ended = tokio::time::timeout(100 * MS, peer.read_to_end(&mut rest)).await;
    assert!(ended.is_ok_and(|read| read.is_ok()), "closed at once, and not reset");
}
