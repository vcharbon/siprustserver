//! One address that several machines listen at, and what a peer and each machine see of
//! their connections as the network leads it from one to the other.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use sip_clock::testkit::advance_settled;
use sip_net::stream::{ByteListener, ByteStreams};
use sip_net::{BindStreamOpts, BindUdpOpts, SignalingNetwork, UdpEndpoint};
use sip_net_testkit::{SimulatedSignalingNetwork, SimulatedStreams};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

fn at(last: u8) -> SocketAddr {
    SocketAddr::from(([192, 0, 2, last], 5060))
}

/// The address both machines listen at, and a peer's.
const SHARED: u8 = 1;
const PEER: u8 = 9;

async fn bind(net: &SimulatedSignalingNetwork, last: u8) -> Box<dyn UdpEndpoint> {
    net.bind_stream(BindStreamOpts::new(BindUdpOpts::new(at(last), 64))).await.expect("binds")
}

/// Two endpoints at [`SHARED`], led to the first, and a peer.
async fn two_and_a_peer() -> (SimulatedSignalingNetwork, [Box<dyn UdpEndpoint>; 3]) {
    let net = SimulatedSignalingNetwork::new(1);
    net.streams().share_address(at(SHARED), Arc::new(|_| 0));
    let ends = [bind(&net, SHARED).await, bind(&net, SHARED).await, bind(&net, PEER).await];
    (net, ends)
}

/// How many messages `endpoint` has read since the last look.
async fn read(endpoint: &dyn UdpEndpoint) -> usize {
    advance_settled(Duration::from_millis(20)).await;
    std::iter::from_fn(|| endpoint.try_recv()).count()
}

const MESSAGE: &[u8] = b"OPTIONS sip:192.0.2.1 SIP/2.0\r\nContent-Length: 0\r\n\r\n";

/// The peer reconnects to the machine the address now leads to and is reached from there.
/// What the first one still writes to it is taken, and arrives nowhere.
#[tokio::test(start_paused = true)]
async fn a_peer_is_reached_from_the_machine_its_address_leads_to_alone() {
    let (net, [first, second, peer]) = two_and_a_peer().await;
    peer.send_to(MESSAGE, at(SHARED)).await.expect("sends");
    assert_eq!([read(&*first).await, read(&*second).await], [1, 0]);

    assert_eq!(net.streams().lead(at(SHARED), 1), [at(PEER)]);
    advance_settled(Duration::from_millis(1)).await;
    net.connect(at(PEER), at(SHARED)).await;
    first.send_to(MESSAGE, at(PEER)).await.expect("takes it");
    assert_eq!(read(&*peer).await, 0);
    second.send_to(MESSAGE, at(PEER)).await.expect("takes it");
    assert_eq!(read(&*peer).await, 1);
    peer.send_to(MESSAGE, at(SHARED)).await.expect("sends");
    assert_eq!([read(&*first).await, read(&*second).await], [0, 1]);
    let opened = |end: &dyn UdpEndpoint| end.stream_counters().expect("a stream").dialled;
    assert_eq!([opened(&*first), opened(&*second)], [0, 0]);
}

/// Leading an address where it leads already breaks nothing, nor does a move touch the
/// connections of another address.
#[tokio::test(start_paused = true)]
async fn a_move_cuts_off_only_who_the_address_leaves() {
    let (net, [first, second, peer]) = two_and_a_peer().await;
    let other = bind(&net, 2).await;
    peer.send_to(MESSAGE, at(SHARED)).await.expect("sends");
    peer.send_to(MESSAGE, at(2)).await.expect("sends");
    assert_eq!([read(&*first).await, read(&*other).await], [1, 1]);
    assert!(net.streams().lead(at(SHARED), 0).is_empty());
    first.send_to(MESSAGE, at(PEER)).await.expect("sends");
    assert_eq!(read(&*peer).await, 1);

    net.streams().lead(at(SHARED), 1);
    other.send_to(MESSAGE, at(PEER)).await.expect("sends");
    assert_eq!([read(&*peer).await, read(&*second).await], [1, 0]);
}

/// What a machine dials from an address led elsewhere is answered to the other machine: it
/// never opens. A connection its peer had from there is cut off, whoever opened it.
#[tokio::test(start_paused = true)]
async fn a_dial_from_an_address_led_elsewhere_never_opens() {
    let (net, [first, second, peer]) = two_and_a_peer().await;
    second.send_to(MESSAGE, at(PEER)).await.expect("takes it");
    assert_eq!(read(&*peer).await, 0);
    advance_settled(Duration::from_secs(5)).await;
    assert_eq!(second.stream_counters().expect("a stream").dial_failures, 1);
    first.send_to(MESSAGE, at(PEER)).await.expect("sends");
    assert_eq!(read(&*peer).await, 1);

    assert_eq!(net.streams().lead(at(SHARED), 1), [at(PEER)]);
    second.send_to(MESSAGE, at(PEER)).await.expect("sends");
    assert_eq!(read(&*peer).await, 1);
}

async fn accepted(listener: &dyn ByteListener) -> sip_net::stream::ByteStream {
    listener.accept().await.expect("accepts").0
}

/// Each end gives a silent connection up at its own limit, not at its peer's.
#[tokio::test(start_paused = true)]
async fn each_end_waits_for_an_acknowledgement_as_long_as_its_own_limit() {
    let streams = SimulatedStreams::new(Duration::from_millis(1));
    let (long, short) = (Duration::from_secs(10), Duration::from_millis(500));
    streams.unacknowledged_within(long);
    let listener = streams.listen(at(1)).await.expect("listens");
    let mut dialled = streams.giving_up_after(short).connect(at(2), at(1)).await.expect("opens");
    let mut taken = accepted(&*listener).await;
    assert_eq!(streams.stall(at(1), at(2)), 1);
    let from = Instant::now();
    dialled.write_all(b"one").await.expect("writes");
    taken.write_all(b"two").await.expect("writes");
    let mut nothing = [0; 8];
    dialled.read(&mut nothing).await.expect_err("given up");
    assert_eq!(from.elapsed(), short);
    taken.read(&mut nothing).await.expect_err("given up");
    assert_eq!(from.elapsed(), long);
}

/// The machine an address left finds an idle connection there dead by its probes alone, and
/// one it wrote to by what nobody acknowledged, however late it wrote.
#[tokio::test(start_paused = true)]
async fn a_connection_cut_off_is_given_up_idle_or_written_to() {
    let streams = SimulatedStreams::new(Duration::from_millis(1));
    let (idle, unacknowledged) = (Duration::from_secs(15), Duration::from_secs(10));
    streams.unacknowledged_within(unacknowledged);
    streams.idle_dead_within(idle);
    streams.share_address(at(SHARED), Arc::new(|_| 0));
    let first = streams.of_one_endpoint().listen(at(SHARED)).await.expect("listens");
    let _second = streams.of_one_endpoint().listen(at(SHARED)).await.expect("listens");
    let _peers = [
        streams.connect(at(PEER), at(SHARED)).await.expect("opens"),
        streams.connect(at(PEER), at(SHARED)).await.expect("opens"),
    ];
    let mut left = [accepted(&*first).await, accepted(&*first).await];
    assert_eq!(streams.lead(at(SHARED), 1).len(), 2);
    let from = Instant::now();
    let mut nothing = [0; 8];
    tokio::time::sleep(Duration::from_secs(14)).await;
    left[1].write_all(b"late").await.expect("is taken");
    left[0].read(&mut nothing).await.expect_err("given up");
    assert_eq!(from.elapsed(), idle);
    left[1].read(&mut nothing).await.expect_err("given up");
    assert_eq!(from.elapsed(), Duration::from_secs(14) + unacknowledged);
}
