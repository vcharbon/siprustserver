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
    UdpPacket { place: Some(tag), ..UdpPacket::unparsed(Bytes::from_static(b"x"), from, None) }
}

/// An endpoint's queue holding `count` messages of one connection.
fn holding(count: u64) -> Inbound {
    let inbound = Inbound::new(1_024);
    let limits = StreamLimits { max_queued: 1_024, ..StreamLimits::default() };
    let lane = inbound.lane(&limits, None);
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
    assert_eq!(inbound.take().await.and_then(|p| p.place), Some(0));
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

/// Opening more connections has no more of a peer's messages refused in a second.
#[tokio::test(start_paused = true)]
async fn what_is_refused_is_counted_for_a_peer_whatever_its_connections() {
    let inbound = Inbound::new(64);
    let (limits, a) = (StreamLimits::DEFAULT, PeerName::new("a").expect("a name"));
    let b = PeerName::new("b").expect("a name");
    let refused = Rate { per_second: 10, burst: 2 };
    let lanes = [inbound.lane(&limits, Some(&a)), inbound.lane(&limits, Some(&a))];
    let other = inbound.lane(&limits, Some(&b));
    let waits: Vec<_> = lanes
        .iter()
        .cycle()
        .take(5)
        .map(|lane| lane.wait_of_one_refused(refused).as_millis())
        .collect();
    assert_eq!(waits, [0, 0, 100, 200, 300]);
    assert!(other.wait_of_one_refused(refused).is_zero());
}

/// Opening more connections gives a peer no more of what is served last.
#[tokio::test]
async fn what_waits_aside_is_counted_for_a_peer_whatever_its_connections() {
    let inbound = Inbound::new(64);
    let limits = StreamLimits::DEFAULT;
    let peer = |name: &str| PeerName::new(name).expect("a name");
    let place_of = |of: Option<&PeerName>| {
        let place = inbound.free_place(&inbound.lane(&limits, of), 1).expect("a place");
        QueuePlace { held: Some(Arc::new(place)), _aside: None }
    };
    let (a, b) = (peer("a"), peer("b"));
    let places = [Some(&a), Some(&a), Some(&b), None, None].map(place_of);
    let [first, second, other, stranger, another] = &places;
    let waiting = first.set_aside(1).expect("the first");
    assert!(second.set_aside(1).is_none() && !second.has_room_aside(1));
    let _others = [other, stranger, another].map(|place| place.set_aside(1).expect("its own"));
    drop(places);
    assert!(!place_of(Some(&a)).has_room_aside(1), "it waits though its connections ended");
    drop(waiting);
    assert!(place_of(Some(&a)).has_room_aside(1));
    for n in 0..1_000 {
        drop(inbound.lane(&limits, Some(&peer(&format!("box{n}")))));
    }
    assert!(inbound.lock().lanes.len() <= 2, "forgotten with its last connection");
}

/// One that opens more connections neither queues more nor is served more.
#[tokio::test]
async fn the_connections_of_a_peer_share_its_places_and_its_turn() {
    let inbound = Inbound::new(1_024);
    let limits = StreamLimits::DEFAULT;
    let peer = |name: &str| PeerName::new(name).expect("a name");
    let (busy, other) = (peer("busy"), peer("other"));
    let mut entered = 0;
    for n in 0..8 {
        let lane = inbound.lane(&limits, Some(&busy));
        while let Some(place) = inbound.free_place(&lane, 1) {
            assert!(inbound.put(ConnectionId::new(n), packet(entered), place));
            entered += 1;
        }
    }
    assert_eq!(entered, limits.max_queued as u64);
    let lane = inbound.lane(&limits, Some(&other));
    let place = inbound.free_place(&lane, 1).expect("its own");
    assert!(inbound.put(ConnectionId::new(9), packet(900), place));
    let taken = [inbound.poll(), inbound.poll()].map(|taken| taken.expect("waits").place);
    assert_eq!(taken, [Some(0), Some(900)], "the next turn is the other's");
}
