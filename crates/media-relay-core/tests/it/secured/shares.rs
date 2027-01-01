//! Whose sources take the places of our key toward a secured side: each party
//! that faces it has its own share of them.

use media_relay_core::{Component, FarAddress, Side, Unsealed};
use srtp::Suite;

use super::scene::{bob, key, rtcp, rtp, Heard, Party, Scene, TAG};
use crate::support::{addr, at_ms, BOB_STATED, SESSION};

const SUITE: Suite = Suite::AeadAes256Gcm;
const CAROL: &str = "198.51.100.77:6000";
/// More sources than one party may have.
const MANY: u32 = 300;

/// `datagram` of `src`, at Bob's side, as it leaves for Alice.
fn said(scene: &mut Scene, src: &str, datagram: &[u8], ms: u64) -> Result<Heard, Unsealed> {
    let at = (Side::B, Component::Rtp);
    let queued = scene.decided(at, src, datagram, at_ms(ms)).unwrap();
    scene.left(queued)
}

/// A flood of sources forged at Bob's address in the clear silences the next
/// party by neither its speech nor its reports, nor the source Alice heard
/// before it.
#[test]
fn sources_forged_at_one_party_silence_no_later_one() {
    type Made = fn(u32) -> Vec<u8>;
    let forged: [Made; 2] = [|ssrc| rtp(ssrc, 1, 1), |ssrc| rtcp(ssrc, 1)];
    for (n, forged) in forged.into_iter().enumerate() {
        let (mut scene, _) = Scene::alice_secured(SUITE);
        said(&mut scene, BOB_STATED, &rtp(0x2222, 1, 1), 20).unwrap();
        for ssrc in 0..MANY {
            let _ = said(&mut scene, BOB_STATED, &forged(0x9000 + ssrc), 20);
        }
        assert!(said(&mut scene, BOB_STATED, &rtp(0x2222, 2, 2), 40).is_ok(), "known: {n}");

        let carol = FarAddress::new(addr(CAROL));
        scene.media.expect_far(SESSION, Side::B, carol, at_ms(1_000)).unwrap();
        let spoken = said(&mut scene, CAROL, &rtp(0x3333, 1, 1), 1_020);
        assert!(spoken.is_ok(), "forged as {n}, her speech: {:?}", spoken.err());
        let reported = said(&mut scene, CAROL, &rtcp(0x4444, 1), 1_040);
        assert!(reported.is_ok(), "forged as {n}, her reports: {:?}", reported.err());
    }
}

/// The party that faces the side under another key, at the address of the one
/// before, is another party.
#[test]
fn sources_of_one_party_key_silence_no_later_one() {
    let (mut scene, _) = Scene::alice_secured(SUITE);
    scene.secure(Side::B, [(TAG, key(SUITE, 10))]);
    for n in 0..8 {
        scene.state(Side::B, bob(), TAG, &key(SUITE, 20 + n), 20 + n).unwrap();
        let mut party = Party::new(SUITE, 20 + n, 10);
        for source in 0..64 {
            let sealed = party.sealed(&rtp(0x1000 * n as u32 + source, 1, 1));
            let sent = said(&mut scene, BOB_STATED, &sealed, 20 + n);
            assert!(sent.is_ok(), "source {source} of party {n}: {:?}", sent.err());
        }
    }
}
