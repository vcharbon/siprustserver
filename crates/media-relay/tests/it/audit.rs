//! What the layer audit of the recorded fabric says of media at its close.
//! A datagram sent to a relay port released past the grace, media still
//! playing when the run ends, and media a bound party never read are
//! findings that fail the audit: a media test stops its senders, lets the
//! last hop land and reads what arrived before it releases and finishes.
//! Each test here breaks one of
//! those on purpose, its stated target, and asserts the finding it draws.

use std::time::Duration;

use media_harness::{reference_clip, ClipName};
use scenario_harness::run::RunReport;

use crate::scene::{Scene, ALICE, BOB, HOP, SESSION};
use media_harness::player::FRAME_SAMPLES;

/// Each failing finding of the run's layer audit: its check and detail.
fn failing(report: &RunReport) -> Vec<(String, String)> {
    report
        .scenario()
        .anomalies
        .into_iter()
        .filter(|a| a.severity.fails())
        .map(|a| (a.check, a.detail))
        .collect()
}

/// Past the grace after a release (one hop and a margin), a datagram toward
/// the released port is no call's last transit.
#[tokio::test(start_paused = true)]
async fn a_datagram_to_a_port_released_past_the_grace_is_undeliverable_at_the_layer_close() {
    let scene = Scene::new("relay-audit-released-port");
    let alice = scene.player("alice", ALICE).await;
    let bob = scene.player("bob", BOB).await;
    let (a, _) = scene.call(SESSION).await;
    let frame = reference_clip(ClipName::Alice)[..FRAME_SAMPLES].to_vec();
    alice.say(frame.clone(), scene.at(a.rtp)).await.unwrap();
    scene.h.advance(HOP * 2).await;
    scene.relay.release(SESSION).await.unwrap();
    let hop_ms = u64::try_from(HOP.as_millis()).unwrap();
    let grace = Duration::from_millis(sip_net_testkit::media::release_grace_ms(hop_ms));
    scene.h.advance(grace + Duration::from_millis(1)).await;
    alice.say(frame, scene.at(a.rtp)).await.unwrap();
    scene.h.advance(HOP).await;
    alice.stop().await;
    bob.stop().await;

    let report = scene.finish().await;
    let undeliverable =
        format!("{ALICE} → {} never delivered (no endpoint bound)", "203.0.113.1:30000");
    assert_eq!(failing(&report), vec![("A2_undeliverable".to_string(), undeliverable)]);
    let audit = report.audit.expect_err("the layer audit fails the run's verdict");
    assert_eq!(audit.check, "A2_undeliverable");
}

#[tokio::test(start_paused = true)]
async fn media_still_playing_at_the_end_fails_the_layer_close() {
    let scene = Scene::new("relay-audit-media-in-flight");
    let alice = scene.player("alice", ALICE).await;
    let bob = scene.player("bob", BOB).await;
    let (a, _) = scene.call(SESSION).await;
    let playing = alice.say(reference_clip(ClipName::Alice), scene.at(a.rtp));
    scene.h.advance(Duration::from_millis(500)).await;
    scene.relay.release(SESSION).await.unwrap();
    bob.stop().await;

    let report = scene.finish().await;
    let checks: Vec<String> = failing(&report).into_iter().map(|(check, _)| check).collect();
    assert_eq!(checks.first().map(String::as_str), Some("A1_inFlightImbalance"), "{checks:?}");
    assert!(checks.iter().any(|c| c == "A2_undeliverable"), "{checks:?}");
    let audit = report.audit.expect_err("the layer audit fails the run's verdict");
    assert_eq!(audit.check, "A1_inFlightImbalance");
    playing.abort();
    assert!(playing.await.unwrap_err().is_cancelled(), "the play ends with the test");
    alice.stop().await;
}

#[tokio::test(start_paused = true)]
async fn media_a_bound_party_never_read_is_a_queue_leak_at_the_layer_close() {
    let scene = Scene::new("relay-audit-unread-media");
    let alice = scene.player("alice", ALICE).await;
    let (deaf_bob, _) = scene.h.bind_media_peer("bob", BOB).await;
    let (a, _) = scene.call(SESSION).await;
    let frames = reference_clip(ClipName::Alice)[..10 * FRAME_SAMPLES].to_vec();
    alice.say(frames, scene.at(a.rtp)).await.unwrap();
    scene.h.advance(HOP * 2).await;
    alice.stop().await;
    scene.relay.release(SESSION).await.unwrap();

    let report = scene.finish().await;
    let queued = ("A3_queueLeak".to_string(), "10 packets queued at layer close".to_string());
    assert_eq!(failing(&report), vec![queued]);
    assert_eq!(report.audit.expect_err("the layer audit fails").check, "A3_queueLeak");
    assert_eq!(deaf_bob.queue_depth(), 10);
}
