//! Whom a door lets in, on the paused clock.

use std::net::Ipv4Addr;
use std::time::Duration;

use tokio::time::advance;

use super::super::rate::REMEMBERED;
use super::*;
use crate::stream::secure::{PeerKeys, PeerName};

const LIMITS: DoorLimits = DoorLimits {
    max_connections: 6,
    max_per_address: 2,
    new_per_address: Rate { per_second: 10, burst: 3 },
    max_per_peer: 2,
    new_per_peer: Rate { per_second: 10, burst: 3 },
};

/// Fast enough to be nobody's bound.
const ANY: Rate = Rate { per_second: 1_000_000, burst: 1_000_000 };

fn ip(last: u8) -> IpAddr {
    Ipv4Addr::new(192, 0, 2, last).into()
}

fn key(keys: &PeerKeys, name: &str) -> PeerKey {
    keys.of(&PeerName::new(name).expect("a name"))
}

fn turned_away(entered: Result<Guest, TurnedAway>) -> Option<TurnedAway> {
    entered.err()
}

#[tokio::test(start_paused = true)]
async fn an_address_has_so_many_connections_until_one_ends() {
    let door = Door::new(LIMITS, false);
    let (first, _second) = (door.enter(ip(1)).expect("enters"), door.enter(ip(1)).expect("enters"));
    assert_eq!(turned_away(door.enter(ip(1))), Some(TurnedAway::AddressFull));
    let _other = door.enter(ip(2)).expect("another address enters");
    drop(first);
    advance(Duration::from_secs(1)).await;
    let _third = door.enter(ip(1)).expect("there is room again");
    assert_eq!(door.count(), 3);
}

#[tokio::test(start_paused = true)]
async fn an_address_opens_them_so_fast() {
    let door = Door::new(LIMITS, false);
    for _ in 0..3 {
        drop(door.enter(ip(1)).expect("enters"));
    }
    assert_eq!(turned_away(door.enter(ip(1))), Some(TurnedAway::AddressRate));
    assert_eq!(turned_away(door.enter(ip(1))), Some(TurnedAway::AddressRate), "costs nothing");
    advance(Duration::from_millis(100)).await;
    drop(door.enter(ip(1)).expect("one came back"));
    assert_eq!(turned_away(door.enter(ip(1))), Some(TurnedAway::AddressRate));
}

/// The customers behind one NAT that come back together all get in, as each proves
/// who it is.
#[tokio::test(start_paused = true)]
async fn who_proves_its_name_takes_nothing_of_its_address() {
    let door = Door::new(DoorLimits { max_connections: 1_000, ..LIMITS }, true);
    let keys = PeerKeys::default();
    let mut inside = Vec::new();
    for n in 0..200 {
        let mut guest = door.enter(ip(1)).expect("enters");
        guest.is(key(&keys, &format!("box{n}"))).expect("a peer");
        inside.push(guest);
    }
    let _strangers = [door.enter(ip(1)).expect("enters"), door.enter(ip(1)).expect("enters")];
    assert_eq!(turned_away(door.enter(ip(1))), Some(TurnedAway::AddressFull));
}

/// A peer that proves its name over and over gets no further than its own rate, then
/// its address's.
#[tokio::test(start_paused = true)]
async fn a_peer_opens_them_so_fast_from_wherever() {
    let door = Door::new(LIMITS, false);
    let keys = PeerKeys::default();
    let come = |from: u8| -> Result<(), TurnedAway> { door.enter(ip(from))?.is(key(&keys, "box")) };
    for from in 1..=3 {
        assert_eq!(come(from), Ok(()));
    }
    for _ in 0..3 {
        assert_eq!(come(4), Err(TurnedAway::PeerRate));
    }
    assert_eq!(come(4), Err(TurnedAway::AddressRate), "nothing was given back");
}

#[tokio::test(start_paused = true)]
async fn a_peer_has_so_many_connections_and_no_other_fewer() {
    let door = Door::new(DoorLimits { new_per_peer: ANY, ..LIMITS }, true);
    let keys = PeerKeys::default();
    let come = |from: u8, name: &str| {
        let mut guest = door.enter(ip(from))?;
        guest.is(key(&keys, name)).map(|()| guest)
    };
    let first = come(1, "box").expect("enters");
    let _second = come(2, "box").expect("enters");
    assert_eq!(turned_away(come(3, "box")), Some(TurnedAway::PeerFull));
    let _other = come(3, "other").expect("enters");
    drop(first);
    let _third = come(3, "box").expect("there is room again");
    assert_eq!(door.count(), 3);
}

#[tokio::test(start_paused = true)]
async fn all_addresses_together_have_so_many() {
    let door = Door::new(LIMITS, false);
    let mut inside: Vec<_> = (1..=6).map(|n| door.enter(ip(n)).expect("enters")).collect();
    assert_eq!(turned_away(door.enter(ip(7))), Some(TurnedAway::Full));
    inside.pop();
    assert!(door.enter(ip(7)).is_ok());
}

/// Of those that prove who they are, strangers take no place, and a peer past the most is
/// told so.
#[tokio::test(start_paused = true)]
async fn strangers_take_no_place_of_the_peers_where_each_proves_its_name() {
    let limits = DoorLimits { max_connections: 2, new_per_peer: ANY, ..LIMITS };
    let door = Door::new(limits, true);
    let keys = PeerKeys::default();
    let _strangers: Vec<_> = (1..=9).map(|n| door.enter(ip(n)).expect("enters")).collect();
    let come = |name: &str| {
        let mut guest = door.enter(ip(20))?;
        guest.is(key(&keys, name)).map(|()| guest)
    };
    let first = come("first").expect("enters");
    let _second = come("second").expect("enters");
    assert_eq!((turned_away(come("third")), door.count()), (Some(TurnedAway::Full), 2));
    drop(first);
    let _third = come("third").expect("there is room again");
}

/// What is refused for want of room costs nothing of the rate.
#[tokio::test(start_paused = true)]
async fn an_address_that_is_full_spends_no_rate() {
    let door = Door::new(LIMITS, true);
    let first = door.enter(ip(1)).expect("enters");
    let _second = door.enter(ip(1)).expect("enters");
    for _ in 0..50 {
        assert_eq!(turned_away(door.enter(ip(1))), Some(TurnedAway::AddressFull));
    }
    drop(first);
    assert!(door.enter(ip(1)).is_ok());
}

/// Whoever holds an IPv6 network holds all of its addresses, and an IPv4 address
/// has one place however it is written.
#[tokio::test(start_paused = true)]
async fn an_address_is_that_of_its_site() {
    let site = |text: &str| Site::of(text.parse().expect("an address"));
    assert_eq!(site("2001:db8:1:2::1"), site("2001:db8:1:2:ffff:ffff:ffff:ffff"));
    assert_ne!(site("2001:db8:1:2::1"), site("2001:db8:1:3::1"));
    assert_eq!(site("::ffff:192.0.2.1"), site("192.0.2.1"));
    assert_ne!(site("::ffff:192.0.2.1"), site("::ffff:192.0.2.2"));
}

/// However many addresses come, few are remembered, those of late among them.
#[tokio::test(start_paused = true)]
async fn the_rates_remembered_are_bounded() {
    let mut rates = Rates::new(Rate { per_second: 1, burst: 1 });
    let now = Instant::now();
    for who in 0..100_000_u32 {
        assert!(rates.take(who, now));
        assert!(rates.recent.len() + rates.older.len() <= REMEMBERED);
    }
    assert!(!rates.take(99_999, now), "of late: remembered");
    assert!(rates.take(0, now), "long ago: forgotten");
}

/// Who spent its rate has none left, though many others came since.
#[tokio::test(start_paused = true)]
async fn what_was_spent_is_remembered_among_the_older() {
    let mut rates = Rates::new(Rate { per_second: 1, burst: 1 });
    let now = Instant::now();
    assert!(rates.take(0, now));
    for who in 1..=u32::try_from(REMEMBERED / 2).expect("a number") {
        rates.take(who, now);
    }
    assert!(rates.older.contains_key(&0));
    assert!(!rates.take(0, now));
}

#[test]
fn each_reason_has_a_label_and_a_place_of_its_own() {
    let labels: std::collections::HashSet<_> = TurnedAway::ALL.map(TurnedAway::label).into();
    assert_eq!(labels.len(), TurnedAway::ALL.len());
    for (place, reason) in TurnedAway::ALL.into_iter().enumerate() {
        assert_eq!(reason as usize, place, "{reason:?}");
    }
}
