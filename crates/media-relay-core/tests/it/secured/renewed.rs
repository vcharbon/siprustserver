//! A side secured anew, put in the clear or released, and what was decided
//! before.

use media_relay_core::{
    Component, DropReason, ExpectFarError, FarAddress, InterfaceId, Side, SideSecurity, Unsealed,
};
use srtp::Suite;

use super::scene::{bob, key, keystream, pair, rtp, Party, Scene, HEADER, TAG};
use crate::support::{addr, at_ms, ALICE, BOB_STATED, CAROL, SESSION};

const SUITE: Suite = Suite::AeadAes256Gcm;
const AT_B: (Side, Component) = (Side::B, Component::Rtp);

/// Nothing decided before the renewal leaves after it: not before the side is
/// stated again, and not under the new key then. What is decided after does.
#[test]
fn what_was_decided_before_a_renewal_is_not_sealed_after_it() {
    let (mut scene, _) = Scene::alice_secured(SUITE);
    let decided: Vec<_> = (0..128)
        .map(|n| scene.decided(AT_B, BOB_STATED, &rtp(1, n, n.into()), at_ms(20)).unwrap())
        .collect();
    let mut decided = decided.into_iter();

    scene.secure(Side::A, [(TAG + 1, key(SUITE, 21))]);
    assert_eq!(
        scene.refusal(Side::B, BOB_STATED, &rtp(1, 200, 200), 40),
        DropReason::NoDestination
    );
    for queued in decided.by_ref().take(64) {
        assert_eq!(scene.left(queued), Err(Unsealed::Withdrawn));
    }
    let stale = scene.state(Side::A, FarAddress::new(addr(ALICE)), TAG, &key(SUITE, 2), 50);
    assert_eq!(stale, Err(ExpectFarError::UnknownKey(TAG)), "the key before is gone");
    let far = FarAddress::new(addr(CAROL));
    scene.state(Side::A, far, TAG + 1, &key(SUITE, 2), 60).unwrap();
    for queued in decided {
        assert_eq!(scene.left(queued), Err(Unsealed::Withdrawn));
    }
    assert_eq!(scene.report().a.unwrap().counters.unsealed.withdrawn, 128);

    let heard = scene.crosses(Side::B, BOB_STATED, &rtp(1, 201, 201), 80);
    assert_eq!(heard.to, addr(CAROL));
    assert_eq!(Party::new(SUITE, 2, 21).opened(&heard.bytes), rtp(1, 201, 201));
}

/// The renewal of one side leaves the other's media crossing under its keys.
#[test]
fn the_other_side_keeps_its_keys() {
    let (mut scene, mut alice) = Scene::alice_secured(SUITE);
    scene.secure(Side::B, [(1, key(SUITE, 11))]);
    scene.state(Side::B, bob(), 1, &key(SUITE, 12), 0).unwrap();
    let mut dave = Party::new(SUITE, 22, 21);
    scene.crosses(Side::A, ALICE, &alice.sealed(&rtp(1, 65_535, 1)), 20);

    scene.secure(Side::B, [(2, key(SUITE, 21))]);
    scene.state(Side::B, bob(), 2, &key(SUITE, 22), 40).unwrap();
    let heard = scene.crosses(Side::A, ALICE, &alice.sealed(&rtp(1, 0, 2)), 60);
    assert_eq!(dave.opened(&heard.bytes), rtp(1, 0, 2));
    let heard = scene.crosses(Side::B, BOB_STATED, &dave.sealed(&rtp(2, 7, 3)), 80);
    assert_eq!(alice.opened(&heard.bytes), rtp(2, 7, 3));
}

/// A datagram decided toward a side in the clear does not leave once the side
/// is secured, nor one decided toward a secured side once it is in the clear.
#[test]
fn nothing_crosses_a_change_between_the_clear_and_keys() {
    let mut scene = Scene::open();
    scene.media.expect_far(SESSION, Side::A, FarAddress::new(addr(ALICE)), at_ms(0)).unwrap();
    scene.media.expect_far(SESSION, Side::B, bob(), at_ms(0)).unwrap();
    let clear = scene.decided(AT_B, BOB_STATED, &rtp(1, 1, 1), at_ms(20)).unwrap();
    scene.secure(Side::A, [(TAG, key(SUITE, 1))]);
    let far = FarAddress::new(addr(ALICE));
    scene.state(Side::A, far, TAG, &key(SUITE, 2), 40).unwrap();
    assert_eq!(scene.left(clear), Err(Unsealed::Withdrawn));

    let secured = scene.decided(AT_B, BOB_STATED, &rtp(1, 2, 2), at_ms(60)).unwrap();
    scene.media.secure(SESSION, Side::A, SideSecurity::Plain).unwrap();
    assert_eq!(scene.left(secured), Err(Unsealed::Withdrawn));
    scene.media.expect_far(SESSION, Side::A, far, at_ms(80)).unwrap();
    assert_eq!(scene.crosses(Side::B, BOB_STATED, &rtp(1, 3, 3), 100).bytes, rtp(1, 3, 3));
}

/// The session of the same name opened again runs under what it is given then.
#[test]
fn what_was_decided_before_a_release_leaves_by_no_later_session() {
    let (mut scene, _) = Scene::alice_secured(SUITE);
    let queued = scene.decided(AT_B, BOB_STATED, &rtp(1, 1, 1), at_ms(20)).unwrap();
    scene.media.close(SESSION);
    for side in [Side::A, Side::B] {
        scene.media.open_side(SESSION, side, pair(side).on(InterfaceId::FIRST), at_ms(40));
    }
    scene.secure(Side::A, [(TAG, key(SUITE, 31))]);
    let far = FarAddress::new(addr(ALICE));
    scene.state(Side::A, far, TAG, &key(SUITE, 32), 40).unwrap();
    assert_eq!(scene.left(queued), Err(Unsealed::Withdrawn));
}

/// A statement repeated, a hold, a resume and a move each keep the one context
/// of the key: no number comes again under it, and the rollover goes on.
#[test]
fn no_statement_starts_the_key_again() {
    let (mut scene, mut alice) = Scene::alice_secured(SUITE);
    let mut streams = std::collections::BTreeSet::new();
    let fars = [ALICE, ALICE, CAROL, ALICE].map(|at| FarAddress::new(addr(at)));
    for (n, far) in (0..).zip(fars) {
        scene.state(Side::A, far, TAG, &key(SUITE, 2), 1_000 * n).unwrap();
        for (step, seq) in [(0, 65_533), (1, 65_534), (2, 65_535), (3, 0), (4, 1)] {
            let plain = rtp(7, seq, 10 * n + step);
            let at = at_ms(1_000 * n + 20 * step);
            let queued = scene.decided(AT_B, BOB_STATED, &plain, at).unwrap();
            let Ok(heard) = scene.left(queued) else { continue };
            assert_eq!(alice.opened(&heard.bytes)[HEADER..], plain[HEADER..]);
            assert!(streams.insert(keystream(&plain, &heard.bytes, HEADER)), "{n}: {seq}");
        }
    }
    assert_eq!(streams.len(), 5, "only the first five numbers were new");
}
