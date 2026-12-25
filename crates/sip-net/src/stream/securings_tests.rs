//! Whose connection is secured where strangers are many.

use std::future::Future;
use std::net::Ipv4Addr;

use super::*;

fn ip(last: u8) -> IpAddr {
    Ipv4Addr::new(192, 0, 2, last).into()
}

fn of(max_securing: usize, max_securing_unknown: usize) -> Securings {
    Securings::new(&StreamLimits { max_securing, max_securing_unknown, ..StreamLimits::DEFAULT })
}

type GivenUp = std::pin::Pin<Box<dyn Future<Output = ()> + Send>>;

async fn come(securings: &Securings, last: u8) -> Option<(Place, GivenUp)> {
    held(securings, securings.enter(ip(last), false)?).await
}

async fn known(securings: &Securings, last: u8) -> Option<(Place, GivenUp)> {
    held(securings, securings.enter(ip(last), true)?).await
}

async fn held(securings: &Securings, entered: Entered) -> Option<(Place, GivenUp)> {
    let given_up = Box::pin(entered.given_up());
    Some((securings.place(entered.listed).await?, given_up))
}

fn is_told(given_up: &mut GivenUp) -> bool {
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    given_up.as_mut().poll(&mut cx).is_ready()
}

/// The oldest of the address that has the most makes way, and nobody else.
#[tokio::test]
async fn a_newcomer_takes_the_place_of_the_heaviest() {
    let securings = of(8, 4);
    let mut held = Vec::new();
    for last in [1, 2, 2, 2] {
        held.push(come(&securings, last).await.expect("a place"));
    }
    let entered = securings.enter(ip(3), false).expect("may wait");
    let told: Vec<bool> = held.iter_mut().map(|(_, given_up)| is_told(given_up)).collect();
    assert_eq!(told, [false, true, false, false]);
    let mut waiting = Box::pin(securings.place(entered.listed));
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(waiting.as_mut().poll(&mut cx).is_pending(), "the socket is still held");
    drop(held.remove(1));
    let _third = waiting.await.expect("a place");
    assert_eq!(securings.count(), 4);
}

/// An address that has as many as any gets no more, and turns nobody out.
#[tokio::test]
async fn the_heaviest_turns_nobody_out() {
    let securings = of(8, 4);
    let mut held = Vec::new();
    for last in [1, 1, 2, 2] {
        held.push(come(&securings, last).await.expect("a place"));
    }
    assert!(securings.enter(ip(2), false).is_none());
    assert!(held.iter_mut().all(|(_, given_up)| !is_told(given_up)));
    held.clear();
    assert!(securings.lines.lock().expect("no fault").strangers.of.is_empty());
    assert_eq!((securings.count(), securings.of_strangers.available_permits()), (0, 4));
}

/// One that waits may be told to make way too: no more wait than there are places.
#[tokio::test]
async fn no_more_wait_than_there_are_places() {
    let securings = of(4, 2);
    let _held = [come(&securings, 1).await, come(&securings, 1).await];
    let waiting: Vec<Entered> = (2..50).filter_map(|n| securings.enter(ip(n), false)).collect();
    assert_eq!(waiting.len(), 48, "each a newcomer from another address");
    let told = waiting.iter().filter(|one| is_told(&mut (Box::pin(one.given_up()) as GivenUp)));
    assert_eq!(told.count(), 46);
    assert_eq!(securings.lines.lock().expect("no fault").strangers.all, 2);
}

#[tokio::test]
async fn who_is_known_waits_for_no_stranger() {
    let securings = of(3, 2);
    let mut strangers = [come(&securings, 1).await, come(&securings, 2).await];
    let _known = known(&securings, 9).await.expect("a place");
    assert!(securings.enter(ip(8), true).is_none(), "all are taken");
    assert!(strangers.iter_mut().flatten().all(|(_, given_up)| !is_told(given_up)));
}

/// One peer known at a few addresses holds every place from them: it keeps out neither a
/// known newcomer nor another.
#[tokio::test]
async fn a_known_address_that_has_several_makes_way() {
    for is_known in [true, false] {
        let securings = of(8, 6);
        let mut held = Vec::new();
        for last in [1, 1, 1, 1, 2, 2, 2, 2] {
            held.push(known(&securings, last).await.expect("a place"));
        }
        let entered = securings.enter(ip(3), is_known).expect("may wait");
        let told: Vec<_> = held.iter_mut().map(|(_, given_up)| is_told(given_up)).collect();
        assert_eq!(told.iter().position(|told| *told), Some(0));
        assert_eq!(told.iter().filter(|told| **told).count(), 1);
        drop(held.remove(0));
        assert!(securings.place(entered.listed).await.is_some());
    }
}

/// Peers that come back together, each from its own address, are secured in the order
/// they came: none makes way for the next.
#[tokio::test]
async fn known_addresses_that_have_one_each_make_no_way() {
    let securings = of(4, 2);
    let mut held = Vec::new();
    for last in 1..=4 {
        held.push(known(&securings, last).await.expect("a place"));
    }
    assert!(securings.enter(ip(9), true).is_none());
    assert!(securings.enter(ip(10), false).is_none());
    assert!(held.iter_mut().all(|(_, given_up)| !is_told(given_up)));
}

/// What is kept for the known ones stays theirs, however many strangers come.
#[tokio::test]
async fn strangers_push_no_known_one_below_what_is_kept() {
    let securings = of(8, 6);
    let mut held = Vec::new();
    for last in [1, 1, 1, 1, 1, 1, 1, 1] {
        held.push(known(&securings, last).await.expect("a place"));
    }
    let _waiting: Vec<_> = (10..60).filter_map(|n| securings.enter(ip(n), false)).collect();
    let told = held.iter_mut().filter_map(|(_, given_up)| is_told(given_up).then_some(()));
    assert_eq!(told.count(), 6);
    let lines = securings.lines.lock().expect("no fault");
    assert_eq!((lines.known.all, lines.strangers.all), (2, 6));
}
