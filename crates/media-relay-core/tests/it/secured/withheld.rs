//! What a held party is not sent, told by its bytes and not by its port where a
//! side is secured.

use media_relay_core::{Component, Direction, DropReason, FarAddress, Side};
use srtp::Suite;

use super::scene::{key, rtcp, rtp, Scene, TAG};
use crate::support::{addr, at_ms, ALICE, BOB_STATED, BOB_STATED_RTCP};

const SUITE: Suite = Suite::AeadAes256Gcm;

#[test]
fn a_held_party_is_sent_reports_and_no_speech_on_either_port() {
    let (mut scene, _) = Scene::alice_secured(SUITE);
    let held = FarAddress::new(addr(ALICE)).with_direction(Direction::SendOnly);
    scene.state(Side::A, held, TAG, &key(SUITE, 2), 10).unwrap();
    for (component, src) in [(Component::Rtp, BOB_STATED), (Component::Rtcp, BOB_STATED_RTCP)] {
        let at = (Side::B, component);
        let speech = scene.decided(at, src, &rtp(1, 1, 1), at_ms(20));
        assert_eq!(speech.err(), Some(DropReason::Withheld), "{component:?}");
        let report = scene.decided(at, src, &rtcp(1, 1), at_ms(20)).unwrap();
        assert!(scene.left(report).is_ok(), "{component:?}");
    }
}
