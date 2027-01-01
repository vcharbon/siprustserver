//! How many sources one key of ours seals for, of one party and of all, and
//! what a place taken is worth.

use media_relay_core::{
    Component, Direction, FarAddress, Side, Unsealed, PARTY_SOURCES, SENT_SOURCES,
};
use srtp::Suite;

use super::scene::{bob, rtcp, rtp, Queued, Scene};
use crate::support::{addr, at_ms, BOB_STATED, SESSION};

const SUITE: Suite = Suite::AeadAes256Gcm;
const SHARE: u32 = PARTY_SOURCES as u32;

/// The `n`th party to face Alice, Bob the first.
fn party(n: u32) -> String {
    if n == 0 {
        BOB_STATED.to_owned()
    } else {
        format!("198.51.100.77:{}", 6_000 + 2 * n)
    }
}

fn state(scene: &mut Scene, far: FarAddress) {
    scene.media.expect_far(SESSION, Side::B, far, at_ms(10)).unwrap();
}

fn queued(scene: &mut Scene, src: &str, datagram: &[u8]) -> Queued {
    scene.decided((Side::B, Component::Rtp), src, datagram, at_ms(20)).unwrap()
}

fn said(scene: &mut Scene, src: &str, datagram: &[u8]) -> Result<(), Unsealed> {
    let queued = queued(scene, src, datagram);
    scene.left(queued).map(|_| ())
}

/// A source takes one place, whatever it sends; a refused one takes none.
#[test]
fn a_party_has_its_share_of_places_and_keeps_them() {
    let (mut scene, _) = Scene::alice_secured(SUITE);
    for ssrc in 0..SHARE {
        let (speech, report) = (rtp(ssrc, 1, 1), rtcp(ssrc, 1));
        let (first, second) = if ssrc % 2 == 0 { (speech, report) } else { (report, speech) };
        assert_eq!(said(&mut scene, BOB_STATED, &first), Ok(()), "{ssrc}");
        assert_eq!(said(&mut scene, BOB_STATED, &second), Ok(()), "{ssrc}");
    }
    let closed = FarAddress { rtcp: None, ..FarAddress::new(addr("0.0.0.0:9")) };
    let held = bob().with_direction(Direction::SendOnly);
    for restated in [None, Some(held), Some(closed.with_direction(Direction::Inactive))] {
        restated.into_iter().for_each(|far| state(&mut scene, far));
        state(&mut scene, bob());
        let spent = Err(Unsealed::KeySpent);
        assert_eq!(said(&mut scene, BOB_STATED, &rtp(SHARE, 1, 1)), spent, "{restated:?}");
        assert_eq!(said(&mut scene, BOB_STATED, &rtcp(SHARE, 1)), spent, "{restated:?}");
    }
    assert_eq!(scene.report().a.unwrap().counters.unsealed.key_spent, 6);
    for ssrc in 0..SHARE {
        assert_eq!(said(&mut scene, BOB_STATED, &rtp(ssrc, 2, 1)), Ok(()), "{ssrc}");
    }
}

/// The shares of sixteen parties are all a key has: one more party has no new
/// source sent, and every source before goes on.
#[test]
fn the_places_of_a_key_are_bounded_over_its_parties() {
    let (mut scene, _) = Scene::alice_secured(SUITE);
    let places = u32::from(SENT_SOURCES.get());
    for ssrc in 0..places {
        if ssrc % SHARE == 0 && ssrc > 0 {
            state(&mut scene, FarAddress::new(addr(&party(ssrc / SHARE))));
        }
        assert_eq!(said(&mut scene, &party(ssrc / SHARE), &rtp(ssrc, 1, 1)), Ok(()), "{ssrc}");
    }
    let last = party(places / SHARE);
    state(&mut scene, FarAddress::new(addr(&last)));
    assert_eq!(said(&mut scene, &last, &rtp(places, 1, 1)), Err(Unsealed::KeySpent));
    for ssrc in 0..places {
        assert_eq!(said(&mut scene, &last, &rtp(ssrc, 2, 1)), Ok(()), "{ssrc}");
    }
}

/// What waited as the next party was stated is its own party's: a new source in
/// it takes no place of the next one's.
#[test]
fn a_datagram_that_waited_takes_no_place_of_the_next_party() {
    let (mut scene, _) = Scene::alice_secured(SUITE);
    let mut waited: Vec<Queued> =
        (0..8).map(|n| queued(&mut scene, BOB_STATED, &rtp(0x9000 + n, 1, 1))).collect();
    let next = party(1);
    state(&mut scene, FarAddress::new(addr(&next)));
    assert!(scene.left(waited.remove(0)).is_ok(), "none of the next party's came yet");
    assert_eq!(said(&mut scene, &next, &rtp(0, 1, 1)), Ok(()));
    for late in waited {
        assert_eq!(scene.left(late), Err(Unsealed::KeySpent));
    }
    for ssrc in 1..SHARE {
        assert_eq!(said(&mut scene, &next, &rtp(ssrc, 1, 1)), Ok(()), "{ssrc}");
    }
    assert_eq!(said(&mut scene, &next, &rtp(SHARE, 1, 1)), Err(Unsealed::KeySpent));
}

/// The latest packet the numbering lets through has an index the key can still
/// tell unused.
#[test]
fn the_latest_packet_numbered_is_sealed_and_a_repeat_of_it_is_not() {
    let (mut scene, _) = Scene::alice_secured(SUITE);
    assert_eq!(said(&mut scene, BOB_STATED, &rtp(1, 1_000, 1)), Ok(()));
    assert_eq!(said(&mut scene, BOB_STATED, &rtp(1, 901, 2)), Ok(()));
    assert_eq!(said(&mut scene, BOB_STATED, &rtp(1, 901, 3)), Err(Unsealed::Repeated));
    assert_eq!(said(&mut scene, BOB_STATED, &rtp(1, 900, 4)), Err(Unsealed::Unconfirmed));
}
