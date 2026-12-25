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
        elapse(1).await;
    }
    elapse(50).await;
    assert_eq!((guarded.counts().securing, guarded.counts().insecure(Insecure::Crowded)), (6, 44));
    let _known = guarded.peer(KNOWN, &format!("alice\n{}", message(1))).await;
    assert_eq!(guarded.received().await.src, at(KNOWN));
    let _late = guarded.peer(9, &format!("bob\n{}", message(2))).await;
    assert_eq!(guarded.received().await.src, at(9), "and a newcomer takes that of the oldest");
}

/// Opens connections that say nothing from each of `addresses`, as many as each may, and
/// again as they are closed.
fn silent(guarded: &Arc<Guarded>, addresses: u8) -> tokio::task::JoinSet<()> {
    let mut all = tokio::task::JoinSet::new();
    for (who, nth) in (0..addresses).flat_map(|who| (0..16_u16).map(move |nth| (who, nth))) {
        let guarded = guarded.clone();
        all.spawn(async move {
            elapse(u64::from(nth) * 110 + u64::from(who)).await;
            loop {
                let from = SocketAddr::from(([198, 51, 100, who], 10_000 + nth));
                let mut one = guarded.net.streams().connect(from, at(SERVER)).await.expect("opens");
                let begun = Instant::now();
                let _ = one.read_to_end(&mut Vec::new()).await;
                if begun.elapsed() < Duration::from_secs(1) {
                    elapse(1_000).await;
                }
            }
        });
    }
    all
}

/// Few addresses or many, each within its own bounds, keep nobody out, known or not.
#[tokio::test(start_paused = true)]
async fn no_number_of_silent_addresses_keeps_a_newcomer_out() {
    for addresses in [12, 16, 64] {
        let guarded = Arc::new(Guarded::new(&[], StreamLimits::DEFAULT).await);
        let _strangers = silent(&guarded, addresses);
        elapse(4_000).await;
        for n in 0..30 {
            let mut honest = guarded.peer(9, &format!("honest{n}\n")).await;
            elapse(300).await;
            assert!(!is_closed(&mut honest).await, "{addresses} addresses, try {n}");
        }
        let now = guarded.counts();
        assert!(now.securing <= 192 && now.insecure(Insecure::Crowded) > 0, "{now:?}");
    }
}

/// A listener that has nearly all the peers it may still takes one more.
#[tokio::test(start_paused = true)]
async fn silent_strangers_take_no_place_of_the_peers() {
    let door = DoorLimits { max_connections: 10, ..DoorLimits::DEFAULT };
    let guarded = Arc::new(Guarded::new(&[], with(door)).await);
    let _strangers = silent(&guarded, 12);
    elapse(4_000).await;
    let mut peers = Vec::new();
    for n in 0..11 {
        peers.push(guarded.peer(KNOWN, &format!("peer{n}\n")).await);
        elapse(100).await;
    }
    let now = guarded.counts();
    assert_eq!((now.inside, now.turned_away(TurnedAway::Full)), (10, 1));
}

/// Whatever ends a connection, its places come back, once.
#[tokio::test(start_paused = true)]
async fn every_way_out_gives_the_places_back() {
    let door = DoorLimits { max_per_peer: 2, ..DoorLimits::DEFAULT };
    let limits = StreamLimits { max_securing: 8, max_securing_unknown: 4, ..with(door) };
    let guarded = Guarded::new(&[], limits).await;
    let lines = ["panic\n", "no name\n", "", "greedy\n", "faulty\n", "\u{16}", "breaking\n"];
    let mut kept = Vec::new();
    for round in 0..200_usize {
        for (n, line) in lines.iter().enumerate() {
            let last = u8::try_from(20 + n).expect("a last byte");
            let from = SocketAddr::from((at(last).ip(), 10_000 + u16::try_from(round).unwrap()));
            let one = guarded.net.streams().connect(from, at(SERVER)).await.expect("connects");
            let mut one = one;
            let _ = one.write_all(line.as_bytes()).await;
            if (round + n) % 3 > 0 {
                kept.push(one);
            }
        }
        elapse(130).await;
        if round % 20 == 0 {
            guarded.dismissed.notify_waiters();
            kept.clear();
        }
    }
    assert!(guarded.counts().insecure(Insecure::Crowded) > 50, "some made way");
    kept.clear();
    guarded.dismissed.notify_waiters();
    elapse(20_000).await;
    let now = guarded.counts();
    assert_eq!((now.inside, now.securing, now.open), (0, 0, 0));
    for last in 20..24 {
        let mut silent = [guarded.peer(last, "").await, guarded.peer(last, "").await];
        elapse(20).await;
        assert_eq!(guarded.counts().securing, 2);
        assert!(!is_closed(&mut silent[0]).await && !is_closed(&mut silent[1]).await);
        drop(silent);
        elapse(100).await;
    }
}

/// This side secures so many of its own at once, whoever they are for.
#[tokio::test(start_paused = true)]
async fn this_side_secures_so_many_of_its_own_at_once() {
    let limits = StreamLimits { max_securing_dialled: 1, ..StreamLimits::DEFAULT };
    let guarded = Guarded::new(&[(5, "trunk"), (6, "other")], limits).await;
    let net = guarded.net.clone();
    let _listening = [
        net.streams().listen(at(5)).await.expect("listens"),
        net.streams().listen(at(6)).await.expect("listens"),
    ];
    guarded.listener.send_to(message(1).as_bytes(), at(5)).await.expect("waits");
    elapse(50).await;
    guarded.listener.send_to(message(2).as_bytes(), at(6)).await.expect("waits");
    elapse(50).await;
    assert_eq!(guarded.counts().insecure_dialled(Insecure::Crowded), 1);
    assert_eq!(*guarded.unreached.lock().unwrap(), [at(6)]);
}
