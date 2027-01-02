//! The keys the parties of one side state over its session's life.

use media_relay_core::{Component, FarAddress, Side};
use srtp::{MasterKey, Protector, Suite};

use super::scene::{key, rtp, sealed_by, Scene, TAG};
use crate::support::{addr, at_ms, ALICE, SESSION};

const SUITE: Suite = Suite::AeadAes256Gcm;
/// A day of refreshes, one each 45 s.
const REFRESHES: u64 = 24 * 3_600 / 45;

fn alice() -> FarAddress {
    FarAddress::new(addr(ALICE))
}

/// The packet whose index is `index`, as a party under `key` sends it that had
/// its rollover counter there.
fn sealed_at(key: MasterKey, index: u64) -> Vec<u8> {
    let mut sends = Protector::new(key, 1.try_into().unwrap());
    for before in (0..index).step_by(30_000) {
        sealed_by(&mut sends, &rtp(1, before as u16, before));
    }
    sealed_by(&mut sends, &rtp(1, index as u16, index))
}

/// Each refresh names a new key of hers, and she goes on under it across her
/// rollovers; none of the keys before is heard again, nor taken back.
#[test]
fn a_party_that_keys_each_refresh_anew_is_heard_for_a_day() {
    let (mut scene, _) = Scene::alice_secured(SUITE);
    let mut heard_before = Vec::new();
    for n in 0..REFRESHES {
        let ms = 45_000 * n;
        let stated = scene.state(Side::A, alice(), TAG, &key(SUITE, 100 + n), ms);
        assert!(stated.is_ok(), "refresh {n}: {stated:?}");
        let sealed = sealed_at(key(SUITE, 100 + n), 1 + 300 * n);
        let heard = scene.decided((Side::A, Component::Rtp), ALICE, &sealed, at_ms(ms + 20));
        assert!(heard.is_ok(), "refresh {n}: {:?}", heard.err());
        heard_before.push(sealed);
    }
    let ms = 45_000 * REFRESHES;
    for n in [0, 1, REFRESHES / 2, REFRESHES - 33] {
        let again = scene.state(Side::A, alice(), TAG, &key(SUITE, 100 + n), ms);
        assert!(again.is_err(), "the key of refresh {n} is taken back");
        let old = &heard_before[n as usize];
        assert!(scene.decided((Side::A, Component::Rtp), ALICE, old, at_ms(ms)).is_err(), "{n}");
    }
    assert!(scene.media.holds(SESSION));
}
