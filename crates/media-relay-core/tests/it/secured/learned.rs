//! Whom a secured side whose source is learned follows.

use media_relay_core::{Component, DropReason, FarChange, Side, OVERLAP};
use srtp::Suite;

use super::scene::{key, learned, rtcp, rtp, Party, Scene, TAG};
use crate::support::{
    addr, at_ms, ALICE, ALICE_RTCP, BOB_STATED, BOB_STATED_RTCP, CAROL, MALLORY, RELAY_IP,
};

const SUITE: Suite = Suite::AeadAes256Gcm;
const SSRC: u32 = 0x1111;
/// Where a translator moves Alice to in mid call.
const ALICE_MOVED: &str = "192.0.2.77:61000";

fn sent_to(scene: &mut Scene, n: u64) -> std::net::SocketAddr {
    scene.crosses(Side::B, BOB_STATED, &rtp(0x2222, n as u16, n), n).to
}

/// Long past the window of a side in the clear.
#[test]
fn it_follows_the_newest_authentic_packet_at_any_time() {
    let (mut scene, mut alice) = Scene::alice_learned(SUITE);
    let [first, late, moved, back] = [1, 2, 3, 4].map(|n| alice.sealed(&rtp(SSRC, n, n.into())));
    scene.crosses(Side::A, ALICE, &first, 20);
    assert_eq!(sent_to(&mut scene, 21), addr(ALICE));

    scene.crosses(Side::A, ALICE_MOVED, &moved, 600_000);
    assert_eq!(sent_to(&mut scene, 22), addr(ALICE_MOVED));
    assert_eq!(scene.crosses(Side::A, ALICE, &late, 600_020).bytes, rtp(SSRC, 2, 2));
    assert_eq!(sent_to(&mut scene, 23), addr(ALICE_MOVED), "a late packet moves nothing");
    assert_eq!(scene.refusal(Side::A, MALLORY, &moved, 600_040), DropReason::Replayed);
    assert_eq!(sent_to(&mut scene, 24), addr(ALICE_MOVED), "nor does a replay");

    scene.crosses(Side::A, ALICE, &back, 600_060);
    assert_eq!(sent_to(&mut scene, 25), addr(ALICE));
}

#[test]
fn rtp_and_rtcp_are_followed_apart() {
    let (mut scene, mut alice) = Scene::alice_learned(SUITE);
    let sealed = alice.sealed(&rtp(SSRC, 1, 1));
    scene.crosses(Side::A, ALICE_MOVED, &sealed, 20);
    let at = (Side::B, Component::Rtcp);
    let queued = scene.decided(at, BOB_STATED_RTCP, &rtcp(0x2222, 1), at_ms(40)).unwrap();
    assert_eq!(scene.left(queued).unwrap().to, addr(ALICE_RTCP));
}

/// Her own packet from where the relay sends nothing, as one on the path can
/// have it come: an address of the relay's, or port 0.
#[test]
fn it_follows_no_address_the_relay_sends_nothing_to() {
    let (mut scene, mut alice) = Scene::alice_learned(SUITE);
    let sealed = alice.sealed(&rtp(SSRC, 1, 1));
    for src in [format!("{RELAY_IP}:4000"), "192.0.2.10:0".to_owned()] {
        assert_eq!(scene.refusal(Side::A, &src, &sealed, 20), DropReason::StrictSource, "{src}");
    }
    assert_eq!(sent_to(&mut scene, 21), addr(ALICE));
    assert_eq!(scene.crosses(Side::A, ALICE_MOVED, &sealed, 40).bytes, rtp(SSRC, 1, 1));
}

/// A party that moves and repeats its key is still told from a recording of
/// it, before and after our own key is renewed.
#[test]
fn a_recording_moves_nothing_after_a_renewal_or_a_move_under_the_same_party_key() {
    let (mut scene, mut alice) = Scene::alice_learned(SUITE);
    let recorded: Vec<_> = (1..=3).map(|n| alice.sealed(&rtp(SSRC, n, n.into()))).collect();
    for (ms, sealed) in (20..).zip(&recorded) {
        scene.crosses(Side::A, ALICE, sealed, ms);
    }

    scene.secure(Side::A, [(TAG + 1, key(SUITE, 21))]);
    scene.state(Side::A, learned(CAROL), TAG + 1, &key(SUITE, 2), 100).unwrap();
    for sealed in &recorded {
        assert_eq!(scene.refusal(Side::A, MALLORY, sealed, 120), DropReason::Replayed);
    }
    assert_eq!(sent_to(&mut scene, 130), addr(CAROL), "the address stated, none learned");

    let onward = alice.sealed(&rtp(SSRC, 4, 4));
    assert_eq!(scene.crosses(Side::A, CAROL, &onward, 140).bytes, rtp(SSRC, 4, 4));
}

/// What was in flight under the party's key before is taken for a while and
/// moves no source; then it is not authentic.
#[test]
fn a_party_key_before_is_heard_for_the_overlap_and_followed_nowhere() {
    let (mut scene, mut alice) = Scene::alice_learned(SUITE);
    let [first, in_flight, later] = [1, 2, 9].map(|n| alice.sealed(&rtp(SSRC, n, n.into())));
    scene.crosses(Side::A, ALICE, &first, 20);

    let stated = scene.state(Side::A, learned(ALICE), TAG, &key(SUITE, 3), 1_000);
    assert_eq!(stated, Ok(FarChange::Changed));
    let mut renewed = Party::new(SUITE, 3, 1);
    let under_new = renewed.sealed(&rtp(SSRC, 3, 30));
    assert_eq!(scene.crosses(Side::A, ALICE, &under_new, 1_020).bytes, rtp(SSRC, 3, 30));
    assert_eq!(scene.crosses(Side::A, MALLORY, &in_flight, 1_040).bytes, rtp(SSRC, 2, 2));
    assert_eq!(sent_to(&mut scene, 1_050), addr(ALICE));

    let end = 1_000 + OVERLAP.as_millis() as u64;
    assert_eq!(scene.refusal(Side::A, ALICE, &later, end), DropReason::NotAuthentic);
}

/// A party at another address is another endpoint: the one before is heard no
/// more, unless it is stated again, and then goes on where it was.
#[test]
fn a_party_at_another_address_ends_the_one_before_at_once() {
    let (mut scene, mut alice) = Scene::alice_learned(SUITE);
    let [first, second, third] = [1, 2, 3].map(|n| alice.sealed(&rtp(SSRC, n, n.into())));
    scene.crosses(Side::A, ALICE, &first, 20);

    scene.state(Side::A, learned(CAROL), TAG, &key(SUITE, 3), 1_000).unwrap();
    assert_eq!(scene.refusal(Side::A, ALICE, &second, 1_020), DropReason::NotAuthentic);

    scene.state(Side::A, learned(ALICE), TAG, &key(SUITE, 2), 2_000).unwrap();
    assert_eq!(scene.refusal(Side::A, ALICE, &first, 2_020), DropReason::Replayed);
    assert_eq!(scene.crosses(Side::A, ALICE, &third, 2_040).bytes, rtp(SSRC, 3, 3));
}
