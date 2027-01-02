//! The statements a secured side takes, and those it refuses.

use media_relay_core::{
    DropReason, ExpectFarError, FarAddress, FarChange, Side, HEARD_KEYS, MAX_PARTY_KEYS,
};
use srtp::Suite;

use super::scene::{bob, key, rtp, Party, Scene, TAG};
use crate::support::{addr, at_ms, ALICE, BOB_STATED, CAROL, RELAY_IP, SESSION};

const SUITE: Suite = Suite::AeadAes256Gcm;

fn alice() -> FarAddress {
    FarAddress::new(addr(ALICE))
}

/// Each refused statement leaves the side speaking and hearing as it did.
#[test]
fn a_refused_statement_changes_nothing() {
    let (mut scene, mut party) = Scene::alice_secured(SUITE);
    let other = key(SUITE, 3);
    let gcm_128 = key(Suite::AeadAes128Gcm, 3);
    let own = FarAddress::new(std::net::SocketAddr::new(RELAY_IP, 4000));
    for (far, ours, theirs, refused) in [
        (FarAddress::new(addr(CAROL)), TAG + 1, &other, ExpectFarError::UnknownKey(TAG + 1)),
        (FarAddress::new(addr(CAROL)), TAG, &gcm_128, ExpectFarError::OtherSuite),
        (own, TAG, &other, ExpectFarError::OwnAddress(own.rtp)),
    ] {
        assert_eq!(scene.state(Side::A, far, ours, theirs, 20), Err(refused));
    }
    let unkeyed = scene.media.expect_far(SESSION, Side::A, alice(), at_ms(20));
    assert_eq!(unkeyed, Err(ExpectFarError::SecuredSide(Side::A)));
    let keyed = scene.state(Side::B, bob(), TAG, &other, 20);
    assert_eq!(keyed, Err(ExpectFarError::PlainSide(Side::B)));

    let sealed = party.sealed(&rtp(1, 1, 1));
    assert_eq!(scene.crosses(Side::A, ALICE, &sealed, 40).bytes, rtp(1, 1, 1));
    let heard = scene.crosses(Side::B, BOB_STATED, &rtp(2, 1, 2), 40);
    assert_eq!((heard.to, party.opened(&heard.bytes)), (addr(ALICE), rtp(2, 1, 2)));
}

/// The side is granted one key a suite and speaks under the one its party
/// took: the others are gone.
#[test]
fn a_side_speaks_under_the_first_key_named_and_no_other() {
    let mut scene = Scene::open();
    let suites = [(1, Suite::AeadAes256Gcm), (2, Suite::AesCm128HmacSha1_80)];
    scene.secure(Side::A, suites.map(|(tag, suite)| (tag, key(suite, tag.into()))));
    scene.media.expect_far(SESSION, Side::B, bob(), at_ms(0)).unwrap();
    let cm = Suite::AesCm128HmacSha1_80;
    assert_eq!(scene.state(Side::A, alice(), 2, &key(cm, 12), 0), Ok(FarChange::Changed));
    let heard = scene.crosses(Side::B, BOB_STATED, &rtp(2, 1, 2), 20);
    assert_eq!(Party::new(cm, 12, 2).opened(&heard.bytes), rtp(2, 1, 2));

    let another = scene.state(Side::A, alice(), 1, &key(SUITE, 12), 40);
    assert_eq!(another, Err(ExpectFarError::UnknownKey(1)));
}

#[test]
fn a_statement_repeated_changes_nothing() {
    let (mut scene, _) = Scene::alice_secured(SUITE);
    assert_eq!(scene.state(Side::A, alice(), TAG, &key(SUITE, 2), 20), Ok(FarChange::Unchanged));
    assert_eq!(scene.state(Side::A, alice(), TAG, &key(SUITE, 3), 40), Ok(FarChange::Changed));
}

/// The keys a side hears under go on where they were, however they alternate;
/// one that as many others followed is refused, whatever is stated after.
#[test]
fn a_party_key_is_taken_back_until_as_many_others_followed() {
    let (mut scene, mut party) = Scene::alice_secured(SUITE);
    let sealed = party.sealed(&rtp(1, 1, 1));
    scene.crosses(Side::A, ALICE, &sealed, 0);
    for n in 1..HEARD_KEYS as u64 {
        scene.state(Side::A, alice(), TAG, &key(SUITE, 100 + n), n).unwrap();
    }
    assert_eq!(scene.state(Side::A, alice(), TAG, &key(SUITE, 2), 100), Ok(FarChange::Changed));
    assert_eq!(scene.refusal(Side::A, ALICE, &sealed, 100), DropReason::Replayed);
    for n in [200, 2] {
        let stated = scene.state(Side::A, alice(), TAG, &key(SUITE, n), 100);
        assert_eq!(stated, Ok(FarChange::Changed), "the one stated longest ago made room: {n}");
    }
    for n in 1..=HEARD_KEYS as u64 {
        scene.state(Side::A, alice(), TAG, &key(SUITE, 200 + n), 100 + n).unwrap();
    }
    for n in [2, 101, 200] {
        let again = scene.state(Side::A, alice(), TAG, &key(SUITE, n), 200);
        assert_eq!(again, Err(ExpectFarError::RetiredPartyKey), "{n}");
    }
    let oldest = scene.state(Side::A, alice(), TAG, &key(SUITE, 201), 200);
    assert_eq!(oldest, Ok(FarChange::Changed));
}

/// Every key stated is known for the session's life, so they are bounded; one
/// heard under is stated again past the bound.
#[test]
fn a_party_key_past_the_bound_is_refused_and_those_heard_are_taken() {
    let (mut scene, _) = Scene::alice_secured(SUITE);
    let last = 100 + MAX_PARTY_KEYS as u64 - 1;
    for n in 101..=last {
        scene.state(Side::A, alice(), TAG, &key(SUITE, n), n).unwrap();
    }
    let past = scene.state(Side::A, alice(), TAG, &key(SUITE, last + 1), last);
    assert_eq!(past, Err(ExpectFarError::TooManyPartyKeys));
    assert_eq!(
        scene.state(Side::A, alice(), TAG, &key(SUITE, last), last),
        Ok(FarChange::Unchanged)
    );
    let before = scene.state(Side::A, alice(), TAG, &key(SUITE, last - 1), last);
    assert_eq!(before, Ok(FarChange::Changed));
}
