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

/// Alice as she states one port for speech and reports (RFC 5761): her RTP
/// address is the one she had, her RTCP address alone is another.
fn muxed() -> FarAddress {
    FarAddress { rtcp: Some(addr(ALICE)), ..alice() }
}

#[test]
fn a_new_party_key_goes_on_as_the_rtcp_address_alone_moves() {
    let (mut scene, mut party) = past_two_rollovers();
    scene.state(Side::A, muxed(), TAG, &key(SUITE, 3), 200).unwrap();
    goes_on(&mut scene, &mut party, 200);
}

#[test]
fn the_same_party_key_goes_on_as_the_rtcp_address_alone_moves() {
    let (mut scene, mut party) = past_two_rollovers();
    scene.state(Side::A, muxed(), TAG, &key(SUITE, 2), 200).unwrap();
    let sealed = party.sealed(&rtp(SSRC, 18_001, 1));
    let heard = scene.decided((Side::A, Component::Rtp), ALICE, &sealed, at_ms(200));
    assert!(heard.is_ok(), "{:?}", heard.err());
}

/// The counter at 1 and a number past 2^15, which a receiver that starts there
/// takes for one before its first rollover.
#[test]
fn a_new_party_key_goes_on_from_one_rollover_as_the_rtcp_address_alone_moves() {
    let (mut scene, mut party) = Scene::alice_secured(SUITE);
    for (ms, seq) in (20..).step_by(20).zip([1, 30_000, 60_000, 24_000, 50_000]) {
        let sealed = party.sealed(&rtp(SSRC, seq, ms));
        scene.crosses(Side::A, ALICE, &sealed, ms);
    }
    scene.state(Side::A, muxed(), TAG, &key(SUITE, 3), 200).unwrap();
    party.sends = party.sends.rekeyed(key(SUITE, 3)).unwrap();
    let sealed = party.sealed(&rtp(SSRC, 50_001, 1));
    let heard = scene.decided((Side::A, Component::Rtp), ALICE, &sealed, at_ms(200));
    assert!(heard.is_ok(), "{:?}", heard.err());
}

#[test]
fn what_was_sent_under_the_former_key_is_heard_as_the_rtcp_address_alone_moves() {
    let (mut scene, mut party) = past_two_rollovers();
    let in_flight = party.sealed(&rtp(SSRC, 18_001, 1));
    scene.state(Side::A, muxed(), TAG, &key(SUITE, 3), 200).unwrap();
    let heard = scene.decided((Side::A, Component::Rtp), ALICE, &in_flight, at_ms(220));
    assert!(heard.is_ok(), "{:?}", heard.err());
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
