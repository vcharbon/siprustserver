//! A far address on the relay's own IP is refused on the network as in the
//! core: two sides stated as each other's relay ports would carry one frame
//! between them every hop for as long as the session lives, and keep its
//! inactivity notice from ever coming.

use std::time::Duration;

use media_relay::ExpectFarFailure;
use media_relay_core::{ExpectFarError, FarAddress, Notice, Side};

use crate::keyring::{on_both, Media};
use crate::scene::{Scene, ALICE, BOB, HOP, INACTIVITY, SESSION};

on_both!(sides_stated_as_each_others_relay_ports_are_refused_and_one_frame_is_forwarded_once);

const FRAME: [u8; 172] = [0x80; 172];

async fn sides_stated_as_each_others_relay_ports_are_refused_and_one_frame_is_forwarded_once(
    media: Media,
) {
    let mut scene = Scene::of(media, "relay-refused-own-address");
    let alice = scene.player("alice", ALICE).await;
    let bob = scene.player("bob", BOB).await;
    let (a, b) = scene.call(SESSION).await;

    let toward_b = scene.state(SESSION, Side::A, FarAddress::new(scene.at(b.rtp))).await;
    let refused = ExpectFarFailure::Refused(ExpectFarError::OwnAddress(scene.at(b.rtp)));
    assert_eq!(toward_b, Err(refused));
    bob.send(&FRAME, scene.at(b.rtp)).await;
    scene.h.advance(HOP + HOP / 2).await;
    let toward_a = scene.state(SESSION, Side::B, FarAddress::new(scene.at(a.rtp))).await;
    let refused = ExpectFarFailure::Refused(ExpectFarError::OwnAddress(scene.at(a.rtp)));
    assert_eq!(toward_a, Err(refused));

    let forwarded_at = HOP;
    let deadline = forwarded_at + INACTIVITY;
    scene.h.advance(deadline - (HOP + HOP / 2) - Duration::from_millis(1)).await;
    assert!(scene.notices.try_recv().is_err(), "no notice before the deadline");
    scene.h.advance(Duration::from_millis(1)).await;
    assert_eq!(
        scene.notices.try_recv().map(|n| n.notice),
        Ok(Notice::Inactive { session: SESSION, idle_since: forwarded_at })
    );

    let report = scene.relay.query(SESSION).await.unwrap().unwrap();
    let (side_a, side_b) = (report.side(Side::A).unwrap(), report.side(Side::B).unwrap());
    assert_eq!(side_b.counters.received.packets, 1, "Bob's one frame, never looped back");
    assert_eq!(side_a.counters.sent.packets, 1);
    assert_eq!(side_a.stated, Some(FarAddress::new(ALICE.parse().unwrap())));
    let heard = alice.stop().await;
    assert_eq!(heard.packets, 1, "Alice hears Bob's frame once");
    assert_eq!(heard.sources, vec![scene.at(a.rtp)]);
    bob.stop().await;
    scene.relay.release(SESSION).await.unwrap();
    let report = scene.finish().await;
    assert!(report.audit.is_ok(), "layer audit: {:?}", report.audit);
}
