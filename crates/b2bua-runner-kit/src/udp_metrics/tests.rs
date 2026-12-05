use std::net::SocketAddr;
use std::time::Duration;

use sip_net::{BindUdpOpts, SignalingNetwork};
use sip_net_testkit::SimulatedSignalingNetwork;

use super::*;

const NORTH: &str = "192.0.2.10:5060";
const SOUTH: &str = "198.51.100.10:5060";

/// A socket of `net` at `addr`, its inbound queue holding `queue_max`.
async fn socket(
    net: &SimulatedSignalingNetwork,
    addr: &str,
    queue_max: usize,
) -> Arc<dyn UdpEndpoint> {
    let at: SocketAddr = addr.parse().expect("an address");
    net.bind_udp(BindUdpOpts::new(at, queue_max)).await.expect("bound").into()
}

/// `n` datagrams from a peer of `net` to `to`, delivered.
async fn send(net: &SimulatedSignalingNetwork, to: &str, n: usize) {
    let peer = net.bind_udp(BindUdpOpts::new("192.0.2.1:5060".parse().expect("an address"), 8));
    let peer = peer.await.expect("the peer");
    for _ in 0..n {
        peer.send_to(b"OPTIONS", to.parse().expect("an address")).await.expect("sent");
    }
    tokio::time::sleep(Duration::from_millis(5)).await;
}

/// Over two homes, each counter and the depth are the sum of the homes', the
/// bound is the sum of their bounds, and a datagram tail-dropped on either
/// home counts.
#[tokio::test(start_paused = true)]
async fn two_homes_sum_their_counters_depth_and_bound() {
    let net = SimulatedSignalingNetwork::new(1);
    let (north, south) = (socket(&net, NORTH, 2).await, socket(&net, SOUTH, 2).await);
    let metrics = over_homes(2, IngressBrakeCounters::new(), vec![north, south]);
    send(&net, NORTH, 1).await;
    send(&net, SOUTH, 3).await;
    assert_eq!(metrics.queue_depth(), 3, "one queued north, two south");
    assert_eq!(metrics.queue_max(), 4);
    let counters = metrics.counters();
    assert_eq!((counters.enqueued, counters.tail_dropped), (3, 1));
    let text = metrics.prometheus_text();
    assert!(text.lines().any(|l| l == "b2bua_udp_queue_depth 3"), "{text}");
    assert!(text.lines().any(|l| l == "b2bua_udp_tail_dropped_total 1"), "{text}");
}

/// Over one home every figure is that socket's own.
#[tokio::test(start_paused = true)]
async fn one_home_reads_its_socket_alone() {
    let net = SimulatedSignalingNetwork::new(1);
    let north = socket(&net, NORTH, 2).await;
    let metrics = over_homes(2, IngressBrakeCounters::new(), vec![north.clone()]);
    send(&net, NORTH, 3).await;
    assert_eq!(metrics.queue_depth(), north.queue_depth() as u64);
    assert_eq!(metrics.queue_max(), 2);
    assert_eq!(metrics.counters(), north.counters());
}
