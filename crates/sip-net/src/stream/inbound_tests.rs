use std::future::Future;
use std::net::SocketAddr;
use std::task::Poll;

use sip_message::Bytes;

use super::*;

/// Tokio's cooperative budget: the ready operations one task poll completes
/// before its next ready one returns pending.
const COOP_BUDGET: u64 = 128;

fn packet(tag: u64) -> UdpPacket {
    let from = SocketAddr::from(([192, 0, 2, 1], 5060));
    UdpPacket::unparsed(Bytes::from_static(b"x"), from, tag)
}

/// An endpoint's queue holding `count` messages of one connection.
fn holding(count: u64) -> Inbound {
    let inbound = Inbound::new(1_024);
    let limits = StreamLimits { max_queued: 1_024, ..StreamLimits::default() };
    let lane = Lane::new(&limits);
    for tag in 0..count {
        let place = inbound.free_place(&lane, 1).expect("a free place");
        assert!(inbound.put(ConnectionId::new(1), packet(tag), place));
    }
    inbound
}

#[tokio::test(start_paused = true)]
async fn a_take_out_of_budget_leaves_its_message_queued() {
    let inbound = holding(1);
    while tokio::task::coop::has_budget_remaining() {
        tokio::task::consume_budget().await;
    }
    {
        let mut take = std::pin::pin!(inbound.take());
        let first = std::future::poll_fn(|cx| Poll::Ready(take.as_mut().poll(cx))).await;
        assert!(first.is_pending(), "a take out of budget is pending");
    }
    assert_eq!(inbound.load().depth, 1, "the dropped take left its message queued");
    assert_eq!(inbound.take().await.map(|p| p.arrival_ms), Some(0));
}

#[tokio::test(start_paused = true)]
async fn a_reader_of_a_full_queue_leaves_the_thread_every_budget() {
    let inbound = Arc::new(holding(4 * COOP_BUDGET));
    let seen = inbound.clone();
    let other = tokio::spawn(async move { seen.load().depth });
    while !other.is_finished() && inbound.load().depth > 0 {
        inbound.take().await.expect("a message waits");
    }
    let left = other.await.expect("the other task ran");
    assert!(left as u64 >= 3 * COOP_BUDGET, "it ran within a budget of takes ({left} left)");
}
