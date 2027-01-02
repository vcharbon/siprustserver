//! A session whose media stops raises its inactivity notice at its last
//! forwarded datagram's arrival plus the inactivity time, exactly, another each
//! inactivity time it stays silent, and stays held. A datagram that reaches its
//! port at the instant the notice is due is forwarded after it, and the notice
//! stands. The notice carries the session's name and the notice address last
//! stated for it.

use std::sync::Arc;
use std::time::Duration;

use media_harness::{reference_clip, ClipName};
use media_relay::RelayNotice;
use media_relay_core::{FarAddress, Notice, Side};

use crate::keyring::{on_both, Media};
use crate::scene::{Scene, ALICE, BOB, HOP, INACTIVITY, SESSION};
use media_harness::player::{FRAME_SAMPLES, PTIME};

on_both!(
    a_frame_reaching_its_port_at_the_deadline_is_forwarded_after_the_notice,
    the_notice_is_raised_at_the_deadline_exactly_and_each_inactivity_time_after,
    the_notice_carries_the_sessions_name_and_notice_address
);

const FRAMES: usize = 50;
const FRAME: [u8; 172] = [0x80; 172];

/// The verdict rests on the order of two tasks woken at the same instant: on
/// the paused current-thread runtime the media owner's timer fires before the
/// port's reader hands the frame over, so the notice is raised first. The
/// crate's inactivity contract allows either order; this test pins the one
/// the runtime gives.
async fn a_frame_reaching_its_port_at_the_deadline_is_forwarded_after_the_notice(media: Media) {
    let mut scene = Scene::of(media, "relay-inactivity-tie");
    let alice = scene.player("alice", ALICE).await;
    let bob = scene.player("bob", BOB).await;
    let (a, _) = scene.call(SESSION).await;

    scene.h.advance(INACTIVITY - HOP).await;
    alice.send(&FRAME, scene.at(a.rtp)).await;
    scene.h.advance(HOP).await;
    let idle_since = Duration::ZERO;
    let notice = scene.notices.try_recv().map(|n| n.notice);
    assert_eq!(notice, Ok(Notice::Inactive { session: SESSION, idle_since }));
    scene.h.advance(HOP).await;
    assert_eq!(bob.heard().packets, 1, "the frame is still forwarded");
    let report = scene.relay.query(SESSION).await.unwrap().unwrap();
    assert!(report.notified);
    assert_eq!(report.last_activity, INACTIVITY, "and reported as the last activity");
    assert_eq!(report.side(Side::A).unwrap().counters.received.packets, 1);

    scene.h.advance(INACTIVITY - HOP - Duration::from_millis(1)).await;
    assert!(scene.notices.try_recv().is_err(), "the frame is activity, the notice stands");
    scene.h.advance(Duration::from_millis(1)).await;
    let notice = scene.notices.try_recv().map(|n| n.notice);
    assert_eq!(notice, Ok(Notice::Inactive { session: SESSION, idle_since: INACTIVITY }));
    alice.stop().await;
    bob.stop().await;
    scene.relay.release(SESSION).await.unwrap();
    let report = scene.finish().await;
    assert!(report.audit.is_ok(), "layer audit: {:?}", report.audit);
}

async fn the_notice_is_raised_at_the_deadline_exactly_and_each_inactivity_time_after(media: Media) {
    let mut scene = Scene::of(media, "relay-inactivity");
    let alice = scene.player("alice", ALICE).await;
    let bob = scene.player("bob", BOB).await;
    let (a, _) = scene.call(SESSION).await;

    let clip = reference_clip(ClipName::Alice)[..FRAMES * FRAME_SAMPLES].to_vec();
    alice.say(clip, scene.at(a.rtp)).await.unwrap();
    let last_send = PTIME * (FRAMES as u32 - 1);
    let last_arrival = last_send + HOP;
    let deadline = last_arrival + INACTIVITY;
    let now = last_send;

    scene.h.advance(deadline - now - Duration::from_millis(1)).await;
    assert!(scene.notices.try_recv().is_err(), "no notice before the deadline");
    scene.h.advance(Duration::from_millis(1)).await;
    assert_eq!(
        scene.notices.try_recv().map(|n| n.notice),
        Ok(Notice::Inactive { session: SESSION, idle_since: last_arrival })
    );
    for _ in 0..2 {
        scene.h.advance(INACTIVITY - Duration::from_millis(1)).await;
        assert!(scene.notices.try_recv().is_err(), "none before the inactivity time");
        scene.h.advance(Duration::from_millis(1)).await;
        assert_eq!(
            scene.notices.try_recv().map(|n| n.notice),
            Ok(Notice::Inactive { session: SESSION, idle_since: last_arrival })
        );
    }
    let report = scene.relay.query(SESSION).await.unwrap().expect("the session stays held");
    assert!(report.notified);
    assert_eq!(report.last_activity, last_arrival);

    alice.stop().await;
    bob.stop().await;
    scene.relay.release(SESSION).await.unwrap();
    let report = scene.finish().await;
    assert!(report.audit.is_ok(), "layer audit: {:?}", report.audit);
}

/// The notice of a session opened by name and stated with a notice address
/// carries both, for the node that last commanded it.
async fn the_notice_carries_the_sessions_name_and_notice_address(media: Media) {
    let mut scene = Scene::of(media, "relay-inactivity-routed");
    let name = "w0|call-2@192.0.2.10|alice-tag#k3x9a2bq";
    let node = "192.0.2.1:5060";
    for (side, party) in [(Side::A, ALICE), (Side::B, BOB)] {
        scene.open(SESSION, name, side).await;
        let far = FarAddress::new(party.parse().unwrap());
        scene.state_notifying(SESSION, side, far, Some(node)).await.unwrap();
    }

    scene.h.advance(INACTIVITY).await;
    let inactive = RelayNotice {
        notice: Notice::Inactive { session: SESSION, idle_since: Duration::ZERO },
        name: Some(Arc::from(name)),
        to: Some(Arc::from(node)),
    };
    assert_eq!(scene.notices.try_recv(), Ok(inactive));
    scene.relay.release(SESSION).await.unwrap();
    let report = scene.finish().await;
    assert!(report.audit.is_ok(), "layer audit: {:?}", report.audit);
}
