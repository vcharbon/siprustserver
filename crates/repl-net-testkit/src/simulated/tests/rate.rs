//! [`Fault::Rate`]: one direction carried at a byte rate on a live fabric.
//!
//! ```text
//!   10 KB/s, 1 ms transit   a 1000-byte body takes ~110 ms to leave, framed
//!   two bodies sent at 0    the first lands at ~110 ms, the second at ~220 ms
//!   heal                    the rate is lifted: the next frame lands at 1 ms
//!   two streams, one body   each stream has its own link: both land at ~110 ms
//! ```

use super::*;
use crate::LinkRate;

/// 10 000 bytes a second, with room for every frame these tests queue.
const SLOW: LinkRate = LinkRate { bytes_per_sec: 10_000, buffer_bytes: 1_000_000 };

/// A frame of a 1000-byte body: about 100 ms on a [`SLOW`] link.
fn body_frame(counter: u64) -> Frame {
    data_frame(counter, &[7u8; 1000])
}

/// Two bodies that leave together on a rated wire arrive spread by their
/// sizes, in order, where an unrated wire lands them together.
#[tokio::test(start_paused = true)]
async fn a_rated_wire_spreads_frames_sent_together() {
    let net = SimulatedReplicationNetwork::with_delay(1);
    let (a, b) = (addr(1015), addr(2015));
    net.apply_fault(Fault::Rate { src: a, dst: b, rate: SLOW });
    let (client, server, _l) = connected_pair(&net, a, b).await;
    send_now(&*client, body_frame(1)).await.unwrap();
    send_now(&*client, body_frame(2)).await.unwrap();

    advance_settled(Duration::from_millis(80)).await;
    assert_eq!(has_frame(&*server).await, None, "the first body left before its bytes did");
    advance_settled(Duration::from_millis(70)).await;
    assert_eq!(has_frame(&*server).await, Some(body_frame(1)));
    assert_eq!(has_frame(&*server).await, None, "the second body left with the first");
    advance_settled(Duration::from_millis(110)).await;
    assert_eq!(has_frame(&*server).await, Some(body_frame(2)));
}

/// Named between two declared endpoints, the rate reaches the stream a
/// puller opened from an ephemeral local, and a heal lifts it.
#[tokio::test(start_paused = true)]
async fn a_rate_between_nodes_reaches_a_pullers_stream_until_healed() {
    let net = SimulatedReplicationNetwork::with_delay(1);
    let (a, b) = (addr(3109), addr(3209));
    net.declare_endpoint("A", a);
    net.declare_endpoint("B", b);
    let listener = net.listen(b).await.unwrap();
    let (client, server) = attributed_pair(&net, &*listener, b, "A").await;

    net.apply_fault(Fault::Rate { src: b, dst: a, rate: SLOW });
    send_now(&*server, body_frame(1)).await.unwrap();
    advance_settled(Duration::from_millis(80)).await;
    assert_eq!(has_frame(&*client).await, None, "the served body ignored the nodes' rate");
    advance_settled(Duration::from_millis(70)).await;
    assert_eq!(client.recv().await, Some(body_frame(1)));

    net.apply_fault(Fault::Heal { a, b });
    send_now(&*server, body_frame(2)).await.unwrap();
    advance_settled(Duration::from_millis(5)).await;
    assert_eq!(has_frame(&*client).await, Some(body_frame(2)), "the heal left the rate on");
}

/// Each stream between two rated nodes runs on a link of its own: bodies
/// sent together on two streams land together, neither queued behind the
/// other's bytes.
#[tokio::test(start_paused = true)]
async fn streams_between_rated_nodes_do_not_queue_behind_each_other() {
    let net = SimulatedReplicationNetwork::with_delay(1);
    let (a, b) = (addr(3110), addr(3210));
    net.declare_endpoint("A", a);
    net.declare_endpoint("B", b);
    let listener = net.listen(b).await.unwrap();
    let (first_client, first_server) = attributed_pair(&net, &*listener, b, "A").await;
    let (second_client, second_server) = attributed_pair(&net, &*listener, b, "A").await;

    net.apply_fault(Fault::Rate { src: b, dst: a, rate: SLOW });
    send_now(&*first_server, body_frame(1)).await.unwrap();
    send_now(&*second_server, body_frame(2)).await.unwrap();
    advance_settled(Duration::from_millis(150)).await;
    assert_eq!(has_frame(&*first_client).await, Some(body_frame(1)));
    assert_eq!(has_frame(&*second_client).await, Some(body_frame(2)), "one link for both streams");
}
