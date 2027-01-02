//! Where a party's rollover counters go on under a new key of its own: at the
//! address it had, whatever the side went through meanwhile.

use media_relay_core::{Component, Direction, FarAddress, Side};
use srtp::{Mki, Protector, Suite};

use super::scene::{key, rtp, Party, Scene, TAG};
use crate::support::{addr, at_ms, ALICE, SESSION};

const SUITE: Suite = Suite::AeadAes256Gcm;
const SSRC: u32 = 1;

fn alice() -> FarAddress {
    FarAddress::new(addr(ALICE))
}

fn closed() -> FarAddress {
    FarAddress { rtcp: None, ..FarAddress::new(addr("0.0.0.0:9")) }
        .with_direction(Direction::Inactive)
}

/// Alice, past her second rollover at 200 ms.
fn past_two_rollovers() -> (Scene, Party) {
    let (mut scene, mut party) = Scene::alice_secured(SUITE);
    for (ms, seq) in (20..).step_by(20).zip([1, 30_000, 60_000, 24_000, 54_000, 18_000]) {
        let sealed = party.sealed(&rtp(SSRC, seq, ms));
        scene.crosses(Side::A, ALICE, &sealed, ms);
    }
    (scene, party)
}

/// Alice goes on under the key 3 and is heard at `ms`.
fn goes_on(scene: &mut Scene, party: &mut Party, ms: u64) {
    party.sends = party.sends.rekeyed(key(SUITE, 3)).unwrap();
    let sealed = party.sealed(&rtp(SSRC, 18_001, 1));
    let at = (Side::A, Component::Rtp);
    let heard = scene.decided(at, ALICE, &sealed, at_ms(ms));
    assert!(heard.is_ok(), "{:?}", heard.err());
}

#[test]
fn a_new_party_key_goes_on_from_the_counter_reached() {
    let (mut scene, mut party) = past_two_rollovers();
    scene.state(Side::A, alice(), TAG, &key(SUITE, 3), 200).unwrap();
    goes_on(&mut scene, &mut party, 200);
}

#[test]
fn a_new_party_key_goes_on_through_a_renewal_of_ours() {
    let (mut scene, mut party) = past_two_rollovers();
    scene.secure(Side::A, [(TAG + 1, key(SUITE, 21))]);
    scene.state(Side::A, alice(), TAG + 1, &key(SUITE, 3), 200).unwrap();
    goes_on(&mut scene, &mut party, 200);
}

#[test]
fn a_new_party_key_goes_on_once_the_side_was_closed() {
    let (mut scene, mut party) = past_two_rollovers();
    scene.media.expect_far(SESSION, Side::A, closed(), at_ms(200)).unwrap();
    scene.state(Side::A, alice(), TAG, &key(SUITE, 3), 220).unwrap();
    goes_on(&mut scene, &mut party, 220);
}

/// The key stated again with an MKI: her packets carry it from then on, and the
/// counter goes on.
#[test]
fn a_party_key_stated_again_with_an_mki_is_heard_under_it() {
    let (mut scene, mut party) = Scene::alice_secured(SUITE);
    let named = || key(SUITE, 2).with_mki(Mki::new(&[7]).unwrap());
    let bare = party.sealed(&rtp(SSRC, 2, 1));
    scene.state(Side::A, alice(), TAG, &named(), 20).unwrap();
    let mut sends = Protector::new(named(), 1.try_into().unwrap());
    let sealed = super::scene::sealed_by(&mut sends, &rtp(SSRC, 1, 1));
    assert_eq!(scene.crosses(Side::A, ALICE, &sealed, 40).bytes, rtp(SSRC, 1, 1));
    let reason = scene.refusal(Side::A, ALICE, &bare, 60);
    assert_eq!(reason, media_relay_core::DropReason::NotAuthentic);
}
