//! What is activity of a session with a secured side, which holds its inactivity
//! notice off: what it sends on, at the instant it arrived.

use media_relay_core::{Component, Side, Unsealed};
use srtp::Suite;

use super::scene::{rtp, Scene};
use crate::support::{at_ms, ALICE, BOB_STATED, INACTIVITY, SESSION};

const SUITE: Suite = Suite::AeadAes256Gcm;
const AT_BOB: (Side, Component) = (Side::B, Component::Rtp);

#[test]
fn a_datagram_that_is_not_sealed_holds_no_notice_off() {
    let (mut scene, _) = Scene::alice_secured(SUITE);
    scene.crosses(Side::B, BOB_STATED, &rtp(1, 1, 1), 20);
    for ms in (1_000..31_000).step_by(1_000) {
        let queued = scene.decided(AT_BOB, BOB_STATED, &rtp(1, 1, 1), at_ms(ms)).unwrap();
        assert_eq!(scene.left(queued), Err(Unsealed::Repeated));
    }
    assert_eq!(scene.report().last_activity, at_ms(20));
    let notice = scene.media.inactive(SESSION, at_ms(20) + INACTIVITY);
    assert!(notice.is_some(), "nothing was sent on since 20 ms");
}

/// Sealed late, it is activity as it arrived; toward the side in the clear, as
/// it is decided.
#[test]
fn a_datagram_sent_on_is_activity_as_it_arrived() {
    let (mut scene, mut alice) = Scene::alice_secured(SUITE);
    let queued = scene.decided(AT_BOB, BOB_STATED, &rtp(1, 1, 1), at_ms(500)).unwrap();
    assert_eq!(scene.report().last_activity, at_ms(0), "not sent on yet");
    let sealed = alice.sealed(&rtp(2, 1, 1));
    scene.crosses(Side::A, ALICE, &sealed, 400);
    assert_eq!(scene.report().last_activity, at_ms(400));
    scene.left(queued).unwrap();
    assert_eq!(scene.report().last_activity, at_ms(500));
}
