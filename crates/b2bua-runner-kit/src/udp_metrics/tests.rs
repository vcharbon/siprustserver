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

/// Counters whose every field holds `unit` times its place, from 1.
fn counters(unit: u64) -> UdpEndpointCounters {
    UdpEndpointCounters {
        enqueued: unit,
        tail_dropped: 2 * unit,
        pre_ingress_dropped: 3 * unit,
        pre_ingress_replies: 4 * unit,
        pre_ingress_reply_failures: 5 * unit,
        pre_ingress_panics: 6 * unit,
        send_would_block: 7 * unit,
        recv_errors: 8 * unit,
        kernel_rx_dropped: 9 * unit,
    }
}

/// Two homes' counters add field by field, each field its own.
#[test]
fn counters_add_field_by_field() {
    assert_eq!(add(counters(1), counters(10)), counters(11));
}

/// Over two homes the depth is the deepest home's, the wait the longest,
/// the bound the configured bound of one socket, and each counter the sum.
#[tokio::test(start_paused = true)]
async fn two_homes_read_the_deepest_queue_the_longest_wait_and_one_bound() {
    let net = SimulatedSignalingNetwork::new(1);
    let (north, south) = (socket(&net, NORTH, 2).await, socket(&net, SOUTH, 2).await);
    let metrics = over_homes(2, IngressBrakeCounters::new(), vec![north.clone(), south.clone()]);
    send(&net, NORTH, 1).await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    send(&net, SOUTH, 3).await;
    assert_eq!((north.queue_depth(), south.queue_depth()), (1, 2));
    assert_eq!(metrics.queue_depth(), 2, "south's, the deeper");
    assert!(wait_ms(north.as_ref()) > wait_ms(south.as_ref()));
    assert_eq!(metrics.queue_wait_ms(), wait_ms(north.as_ref()), "north's, the longer");
    assert_eq!(metrics.queue_max(), 2, "one socket's bound");
    let counters = metrics.counters();
    assert_eq!((counters.enqueued, counters.tail_dropped), (3, 1));
    let text = metrics.prometheus_text();
    assert!(text.lines().any(|l| l == "b2bua_udp_queue_depth 2"), "{text}");
    assert!(text.lines().any(|l| l == "b2bua_udp_tail_dropped_total 1"), "{text}");
}

/// The same with the homes' roles swapped: the first home the deepest, the
/// further one the longest waiting.
#[tokio::test(start_paused = true)]
async fn the_first_home_deepest_and_the_further_one_longest_waiting() {
    let net = SimulatedSignalingNetwork::new(1);
    let (north, south) = (socket(&net, NORTH, 4).await, socket(&net, SOUTH, 4).await);
    let metrics = over_homes(4, IngressBrakeCounters::new(), vec![north.clone(), south.clone()]);
    send(&net, SOUTH, 1).await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    send(&net, NORTH, 3).await;
    assert_eq!((north.queue_depth(), south.queue_depth()), (3, 1));
    assert_eq!(metrics.queue_depth(), 3, "north's, the deeper");
    assert!(wait_ms(south.as_ref()) > wait_ms(north.as_ref()));
    assert_eq!(metrics.queue_wait_ms(), wait_ms(south.as_ref()), "south's, the longer");
}

/// Over one home every figure is that socket's own, its wait included.
#[tokio::test(start_paused = true)]
async fn one_home_reads_its_socket_alone() {
    let net = SimulatedSignalingNetwork::new(1);
    let north = socket(&net, NORTH, 2).await;
    let metrics = over_homes(2, IngressBrakeCounters::new(), vec![north.clone()]);
    send(&net, NORTH, 3).await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(metrics.queue_depth(), north.queue_depth() as u64);
    assert!(wait_ms(north.as_ref()) >= 30);
    assert_eq!(metrics.queue_wait_ms(), wait_ms(north.as_ref()));
    assert_eq!(metrics.queue_max(), 2);
    assert_eq!(metrics.counters(), north.counters());
}
