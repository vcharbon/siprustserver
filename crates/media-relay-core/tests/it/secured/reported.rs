//! What a secured side's party says in its SRTCP of the media sealed for it.

use media_relay_core::{Component, DropReason, Reported, Side};
use srtp::Suite;

use super::scene::{key, sealed_by, Scene};
use crate::reported::{block, rr, rtp, since, sr};
use crate::support::{at_ms, ALICE, BOB_STATED};

const SUITE: Suite = Suite::AeadAes256Gcm;
const BOBS: u32 = 0xb;

/// Bob's packet and his sender report are sealed for Alice, whose reports are opened:
/// under her key they count, under another, or a second time, they are refused.
#[test]
fn a_secured_partys_reports_count_once_they_are_opened() {
    let (mut scene, mut alice) = Scene::alice_secured(SUITE);
    scene.crosses(Side::B, BOB_STATED, &rtp(0, 1, BOBS), 0);
    scene.crosses(Side::B, BOB_STATED, &sr(BOBS, 7, &[]), 1_000);
    let report = alice.sealed(&rr(&[since(7, 32_768, block(BOBS, 1))]));
    scene.crosses(Side::A, ALICE, &report, 1_540);
    assert_eq!(scene.refusal(Side::A, ALICE, &report, 1_541), DropReason::Replayed);
    let mut mallory = srtp::Protector::new(key(SUITE, 66), media_relay_core::MAX_SOURCES);
    sealed_by(&mut mallory, &rr(&[]));
    let forged = sealed_by(&mut mallory, &rr(&[block(BOBS, 2)]));
    assert_eq!(scene.refusal(Side::A, ALICE, &forged, 1_550), DropReason::NotAuthentic);
    let told =
        Reported { loss_percent: 25, jitter_ms: Some(10), round_trip_ms: Some(40), samples: 1 };
    assert_eq!(scene.report().a.unwrap().statistics.reported(), Some(told));
}

/// A source decided toward Alice and not yet sealed was not sent to her.
#[test]
fn a_source_is_sent_once_it_is_sealed() {
    let (mut scene, mut alice) = Scene::alice_secured(SUITE);
    let at_bobs = (Side::B, Component::Rtp);
    let waits = scene.decided(at_bobs, BOB_STATED, &rtp(0, 1, BOBS), at_ms(0)).unwrap();
    scene.crosses(Side::A, ALICE, &alice.sealed(&rr(&[block(BOBS, 1)])), 10);
    assert_eq!(scene.report().a.unwrap().statistics.reported(), None);
    scene.left(waits).unwrap();
    scene.crosses(Side::A, ALICE, &alice.sealed(&rr(&[block(BOBS, 1)])), 20);
    let told = scene.report().a.unwrap().statistics.reported();
    assert_eq!(told.map(|told| told.samples), Some(1));
}
