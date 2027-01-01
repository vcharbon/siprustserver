//! The test control that lets a session go as a relay lets one go on its
//! own: its ports are unbound and its pairs freed as at a release, the
//! ledger counts it released, a far address stated after it is answered not
//! held, and one notice "gone" goes out with the session's name and the
//! notice address of the node that last stated one of its far addresses.

use std::sync::Arc;

use media_relay::{ExpectFarFailure, RelayNotice};
use media_relay_core::{ExpectFarError, FarAddress, FarChange, Notice, PortPair, SessionId, Side};
use sip_net::BindUdpOpts;

use crate::keyring::{on_both, Media};
use crate::scene::{recorded, Scene, ALICE, BOB, PAIRS, SESSION};

on_both!(
    an_expired_session_is_gone_and_its_notice_carries_its_name_and_notice_address,
    the_notice_goes_to_the_notice_address_last_stated_and_a_statement_with_none_keeps_it,
    a_session_released_or_never_held_expires_nothing_and_raises_no_notice,
    a_session_opened_again_after_its_release_keeps_no_notice_address_of_the_released_one
);

/// The name the scene's session is opened under.
const NAME: &str = "w0|call-1@192.0.2.10|alice-tag#k3x9a2bq";
/// The notice address of the node that states the session first.
const FIRST_NODE: &str = "192.0.2.1:5060";
/// The notice address of the node that states the session later.
const LATER_NODE: &str = "192.0.2.2:5060";

/// Both sides of [`SESSION`] opened under [`NAME`].
async fn opened(scene: &Scene) -> (PortPair, PortPair) {
    let a = scene.open(SESSION, NAME, Side::A).await;
    let b = scene.open(SESSION, NAME, Side::B).await;
    (a, b)
}

/// `party`'s far address, stated on `side` of [`SESSION`] with `notices`.
async fn state(scene: &Scene, side: Side, party: &str, notices: Option<&str>) {
    let far = FarAddress::new(party.parse().unwrap());
    scene.state_notifying(SESSION, side, far, notices).await.unwrap();
}

async fn an_expired_session_is_gone_and_its_notice_carries_its_name_and_notice_address(
    media: Media,
) {
    let mut scene = Scene::of(media, "relay-expire");
    let (a, b) = opened(&scene).await;
    state(&scene, Side::A, ALICE, Some(FIRST_NODE)).await;
    state(&scene, Side::B, BOB, Some(FIRST_NODE)).await;

    assert!(scene.relay.expire(SESSION).await.unwrap(), "the relay held the session");
    let gone = RelayNotice {
        notice: Notice::Gone { session: SESSION },
        name: Some(Arc::from(NAME)),
        to: Some(Arc::from(FIRST_NODE)),
    };
    assert_eq!(scene.notices.try_recv(), Ok(gone));
    assert!(scene.notices.try_recv().is_err(), "one notice");

    let names = scene.relay.names().await.unwrap();
    assert!(names.held.is_empty(), "{names:?}");
    assert_eq!((names.granted, names.released), (1, 1), "the ledger counts it released");
    let status = scene.relay.status().await.unwrap();
    assert_eq!((status.counters.sessions, status.counters.free_pairs), (0, usize::from(PAIRS)));
    let net = recorded(&scene.h);
    for port in [a.rtp, a.rtcp, b.rtp, b.rtcp] {
        let rebind = net.bind_udp(BindUdpOpts::new(scene.at(port), 8)).await;
        assert!(rebind.is_ok(), "port {port} is free on the network");
    }
    let far = FarAddress::new(ALICE.parse().unwrap());
    let late = scene.state_notifying(SESSION, Side::A, far, Some(FIRST_NODE)).await;
    assert_eq!(late, Err(ExpectFarFailure::Refused(ExpectFarError::NotHeld(SESSION))));

    let report = scene.finish().await;
    assert!(report.audit.is_ok(), "layer audit: {:?}", report.audit);
}

/// A later node states the far address the session already has, as a node
/// that took the call over does: the notice address moves to it all the
/// same. A statement naming none, and one the relay refuses, leave it
/// there.
async fn the_notice_goes_to_the_notice_address_last_stated_and_a_statement_with_none_keeps_it(
    media: Media,
) {
    let mut scene = Scene::of(media, "relay-expire-later-node");
    let (a, _) = opened(&scene).await;
    state(&scene, Side::A, ALICE, Some(FIRST_NODE)).await;
    state(&scene, Side::B, BOB, Some(FIRST_NODE)).await;
    let bob = FarAddress::new(BOB.parse().unwrap());
    let again = scene.state_notifying(SESSION, Side::B, bob, Some(LATER_NODE)).await;
    assert_eq!(again, Ok(FarChange::Unchanged));
    state(&scene, Side::A, ALICE, None).await;
    let own = FarAddress::new(scene.at(a.rtp));
    let refused = scene.state_notifying(SESSION, Side::A, own, Some(FIRST_NODE)).await;
    assert_eq!(
        refused,
        Err(ExpectFarFailure::Refused(ExpectFarError::OwnAddress(scene.at(a.rtp))))
    );

    assert!(scene.relay.expire(SESSION).await.unwrap());
    let notice = scene.notices.try_recv().unwrap();
    assert_eq!(notice.to, Some(Arc::from(LATER_NODE)));

    let report = scene.finish().await;
    assert!(report.audit.is_ok(), "layer audit: {:?}", report.audit);
}

async fn a_session_released_or_never_held_expires_nothing_and_raises_no_notice(media: Media) {
    let mut scene = Scene::of(media, "relay-expire-not-held");
    opened(&scene).await;
    state(&scene, Side::A, ALICE, Some(FIRST_NODE)).await;
    scene.relay.release(SESSION).await.unwrap();

    assert!(!scene.relay.expire(SESSION).await.unwrap(), "released");
    assert!(!scene.relay.expire(SessionId(2)).await.unwrap(), "never held");
    assert!(scene.notices.try_recv().is_err(), "no notice");
    let names = scene.relay.names().await.unwrap();
    assert_eq!((names.granted, names.released), (1, 1));

    let report = scene.finish().await;
    assert!(report.audit.is_ok(), "layer audit: {:?}", report.audit);
}

/// A session released, then opened again under its name and stated with no
/// notice address: the released session's address went with it.
async fn a_session_opened_again_after_its_release_keeps_no_notice_address_of_the_released_one(
    media: Media,
) {
    let mut scene = Scene::of(media, "relay-expire-reopened");
    opened(&scene).await;
    state(&scene, Side::A, ALICE, Some(FIRST_NODE)).await;
    scene.relay.release(SESSION).await.unwrap();
    opened(&scene).await;
    state(&scene, Side::A, ALICE, None).await;

    assert!(scene.relay.expire(SESSION).await.unwrap());
    let gone = RelayNotice {
        notice: Notice::Gone { session: SESSION },
        name: Some(Arc::from(NAME)),
        to: None,
    };
    assert_eq!(scene.notices.try_recv(), Ok(gone));

    let report = scene.finish().await;
    assert!(report.audit.is_ok(), "layer audit: {:?}", report.audit);
}

#[tokio::test(start_paused = true)]
async fn an_unnamed_session_never_stated_with_a_notice_address_expires_with_neither() {
    let mut scene = Scene::new("relay-expire-unnamed");
    for side in [Side::A, Side::B] {
        scene.relay.allocate(SESSION, side).await.unwrap();
    }

    assert!(scene.relay.expire(SESSION).await.unwrap());
    let gone = RelayNotice { notice: Notice::Gone { session: SESSION }, name: None, to: None };
    assert_eq!(scene.notices.try_recv(), Ok(gone));

    let report = scene.finish().await;
    assert!(report.audit.is_ok(), "layer audit: {:?}", report.audit);
}
