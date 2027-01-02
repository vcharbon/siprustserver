//! What a secured side's party sent, read once it is opened and under the numbers
//! the party gave it.

use media_relay_core::{Component, DropReason, FarAddress, Flow, Numbers, Side};
use srtp::Suite;

use super::scene::{bob, key, rtcp, rtp, Party, Scene, TAG};
use crate::support::{addr, at_ms, ALICE, BOB_STATED, CAROL};

const SUITE: Suite = Suite::AeadAes256Gcm;

/// Alice restarts her source toward a secured Bob, where the relay numbers it on:
/// hers are the numbers counted. A copy of hers is refused, and is no duplicate.
#[test]
fn the_party_s_own_numbers_are_counted_and_a_replay_is_none() {
    let (mut scene, mut alice) = Scene::alice_secured(SUITE);
    scene.secure(Side::B, [(1, key(SUITE, 11))]);
    scene.state(Side::B, bob(), 1, &key(SUITE, 12), 0).unwrap();
    for (seq, ms) in [(65_534, 0), (1, 20), (2, 40)] {
        let sealed = alice.sealed(&rtp(9, seq, ms));
        scene.crosses(Side::A, ALICE, &sealed, ms);
        assert_eq!(scene.refusal(Side::A, ALICE, &sealed, ms + 1), DropReason::Replayed);
    }
    let side = scene.report().a.unwrap();
    let numbers = Numbers { expected: 5, lost: 2, ..Numbers::default() };
    assert_eq!((side.statistics.rtp().packets, side.statistics.rtp().numbers), (3, numbers));
    assert_eq!(side.statistics.sources().next().unwrap().0.get(), 9);
    assert_eq!(side.counters.dropped_replayed, 3);
    assert_eq!(side.statistics.rtp().last, Some(at_ms(40)));
}

/// What Alice sends between the renewal of her keys and her next statement is
/// refused: no loss, and told.
#[test]
fn what_a_renewal_refuses_is_a_gap_forgiven() {
    let (mut scene, mut alice) = Scene::alice_secured(SUITE);
    scene.crosses(Side::A, ALICE, &alice.sealed(&rtp(9, 1, 1)), 0);
    scene.secure(Side::A, [(TAG + 1, key(SUITE, 21))]);
    let refused = scene.refusal(Side::A, ALICE, &alice.sealed(&rtp(9, 2, 2)), 20);
    assert_eq!(refused, DropReason::NotStated);
    scene.state(Side::A, FarAddress::new(addr(CAROL)), TAG + 1, &key(SUITE, 22), 30).unwrap();
    let mut moved = Party::new(SUITE, 22, 21);
    scene.crosses(Side::A, CAROL, &moved.sealed(&rtp(9, 3, 3)), 40);
    let numbers = Numbers { expected: 2, gaps_forgiven: 1, ..Numbers::default() };
    assert_eq!(scene.report().a.unwrap().statistics.rtp().numbers, numbers);
}

/// Reports cross a secured side, each way, as long as they are on the wire there.
#[test]
fn rtcp_is_counted_each_way_as_long_as_it_is_on_the_wire() {
    let (mut scene, mut alice) = Scene::alice_secured(SUITE);
    let (plain, sealed) = (rtcp(1, 1), alice.sealed(&rtcp(1, 1)));
    let from_alice = scene.decided((Side::A, Component::Rtp), ALICE, &sealed, at_ms(0)).unwrap();
    scene.left(from_alice).unwrap();
    let from_bob = scene.decided((Side::B, Component::Rtp), BOB_STATED, &plain, at_ms(5)).unwrap();
    let heard = scene.left(from_bob).unwrap();
    assert_eq!(heard.bytes.len(), sealed.len());
    let of = |len: usize| Flow { packets: 1, bytes: len as u64 };
    let report = scene.report();
    let [alice, bob] = [report.a, report.b].map(|side| side.unwrap().statistics);
    assert_eq!((alice.received_rtcp, alice.sent_rtcp), (of(sealed.len()), of(sealed.len())));
    assert_eq!((bob.received_rtcp, bob.sent_rtcp), (of(plain.len()), of(plain.len())));
    assert_eq!(alice.sources().count() + bob.sources().count(), 0);
}
