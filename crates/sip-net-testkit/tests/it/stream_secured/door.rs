//! Who may hold a connection of a listener that knows its peers, and how many.

use sip_net::stream::{DoorLimits, Rate, TurnedAway};

use super::*;

const ANY: Rate = Rate { per_second: 1_000_000, burst: 1_000_000 };

fn with(door: DoorLimits) -> StreamLimits {
    StreamLimits { door, ..StreamLimits::DEFAULT }
}

/// A trunk may have no call for hours.
#[tokio::test(start_paused = true)]
async fn an_authenticated_peer_may_be_silent_for_hours() {
    let guarded = Guarded::new(&[], StreamLimits::DEFAULT).await;
    let mut trunk = guarded.peer(7, "trunk\n").await;
    elapse(3 * 3_600_000).await;
    assert_eq!(guarded.counts().open, 1);
    trunk.write_all(message(1).as_bytes()).await.expect("writes");
    assert_eq!(guarded.received().await.peer.expect("a peer").name, name("trunk"));
}

/// Many boxes behind one NAT each count for themselves.
#[tokio::test(start_paused = true)]
async fn the_boxes_behind_one_address_come_back_together() {
    let guarded = Guarded::new(&[], StreamLimits::DEFAULT).await;
    let mut boxes = Vec::new();
    for n in 0..100 {
        boxes.push(guarded.peer(7, &format!("box{n}\n")).await);
    }
    elapse(100).await;
    assert_eq!((guarded.counts().open, guarded.counts().inside), (100, 100));
    assert_eq!(guarded.counts().turned_away(TurnedAway::AddressRate), 0);
}

/// Its connections past the bound are closed with nothing read of them, whatever
/// address they come from, and nobody else has fewer.
#[tokio::test(start_paused = true)]
async fn one_peer_holds_so_many_and_takes_nobody_elses() {
    let door = DoorLimits { max_per_peer: 2, new_per_peer: ANY, ..DoorLimits::DEFAULT };
    let guarded = Guarded::new(&[], with(door)).await;
    let _held = [guarded.peer(2, "greedy\n").await, guarded.peer(3, "greedy\n").await];
    elapse(100).await;
    let mut third = guarded.peer(4, &format!("greedy\n{}", message(1))).await;
    elapse(50).await;
    assert!(is_closed(&mut third).await);
    assert!(guarded.listener.try_recv().is_none(), "nothing of it is read");
    assert_eq!(guarded.counts().turned_away(TurnedAway::PeerFull), 1);
    assert_eq!((guarded.counts().open, guarded.counts().inside), (2, 2));
    let _other = guarded.peer(4, &format!("alice\n{}", message(2))).await;
    assert_eq!(guarded.received().await.peer.expect("a peer").name, name("alice"));
}

/// Each connection costs a handshake: a peer that comes back without end gets no
/// further than its rate.
#[tokio::test(start_paused = true)]
async fn one_peer_that_comes_back_without_end_is_slowed() {
    let guarded = Guarded::new(&[], StreamLimits::DEFAULT).await;
    let begun = Instant::now();
    for n in 0..200_u32 {
        let from = u8::try_from(n % 50).expect("a last byte").saturating_add(10);
        drop(guarded.peer(from, "restless\n").await);
        elapse(5).await;
    }
    elapse(100).await;
    let (served, slowed) =
        (guarded.counts().accepted, guarded.counts().turned_away(TurnedAway::PeerRate));
    assert_eq!(served + slowed, 200);
    let allowed = 20 + 10 * begun.elapsed().as_secs();
    assert!((allowed - 10..=allowed + 10).contains(&served), "{served} of {allowed}");
}

/// Strangers that say nothing, from as many addresses as they like, take the places
/// kept for nobody: whoever comes from a known address is secured at once.
#[tokio::test(start_paused = true)]
async fn strangers_leave_a_place_to_who_comes_from_a_known_address() {
    let limits = StreamLimits { max_securing: 8, max_securing_unknown: 6, ..StreamLimits::DEFAULT };
    let guarded = Guarded::new(&[], limits).await;
    let mut silent = Vec::new();
    for last in 100..150 {
        silent.push(guarded.peer(last, "").await);
    }
    elapse(50).await;
    assert_eq!((guarded.counts().securing, guarded.counts().insecure(Insecure::Crowded)), (6, 44));
    let _known = guarded.peer(KNOWN, &format!("alice\n{}", message(1))).await;
    assert_eq!(guarded.received().await.src, at(KNOWN));
    elapse(5_000).await;
    let _late = guarded.peer(9, &format!("bob\n{}", message(2))).await;
    assert_eq!(guarded.received().await.src, at(9), "the places are free again");
}
