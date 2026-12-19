//! Every end of an anchored call releases its relay session: a BYE from the
//! callee, a BYE the callee leaves unanswered (the terminating safety timer),
//! a CANCEL before the answer, a rejected setup; and a relay with no session
//! to grant refuses the call with a 503 and holds nothing.

use std::time::Duration;

use b2bua_harness::{callflow, settle_until};

use crate::scene::{Anchored, ANSWER, HOP, OFFER};

#[tokio::test(start_paused = true)]
async fn a_bye_from_the_callee_releases_the_session() {
    let anchored = Anchored::new("anchored-callee-bye", 8).await;
    let scene = &anchored.scene;
    let mut call =
        scene.alice.invite(&scene.bob).with_sdp(OFFER).through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    call.ack().await;
    scene.bob.receive("ACK").await;
    assert_eq!(anchored.sessions().await, 1, "the answered call holds its session");

    let mut bye = uas.dialog().bye().await;
    scene.alice.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    scene.h.advance(HOP).await;
    assert_eq!(anchored.sessions().await, 0, "the callee's BYE released it");
    anchored.finish().await;
}

/// `TERMINATING_TIMEOUT_MS` in `crates/call/src/helpers.rs`.
const TERMINATING_TIMEOUT: Duration = Duration::from_secs(32);

#[tokio::test(start_paused = true)]
async fn a_bye_left_unanswered_releases_the_session_at_the_terminating_safety_timer() {
    let anchored = Anchored::new("anchored-bye-unanswered", 8).await;
    let scene = &anchored.scene;
    let mut dialog = callflow::Call::new(&scene.alice, &scene.bob, scene.b2bua.addr)
        .offer(OFFER)
        .answer(ANSWER)
        .establish()
        .await;
    let mut bye = dialog.bye().await;
    scene.bob.receive("BYE").await;
    bye.expect(200).await;
    assert_eq!(anchored.sessions().await, 1, "held while the callee's BYE is unanswered");

    scene.h.advance(TERMINATING_TIMEOUT + Duration::from_secs(1)).await;
    settle_until(|| scene.b2bua.is_reaped()).await;
    scene.h.advance(HOP).await;
    assert_eq!(anchored.sessions().await, 0, "the safety timer's end released it");
    assert!(scene.bob.drain().await > 0, "the silent callee read the BYE's retransmissions");
    anchored.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_cancel_before_the_answer_releases_the_session() {
    let anchored = Anchored::new("anchored-cancel", 8).await;
    let scene = &anchored.scene;
    let mut call =
        scene.alice.invite(&scene.bob).with_sdp(OFFER).through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    assert_eq!(anchored.sessions().await, 1, "the ringing call holds its session");

    let mut cancel = call.cancel().await;
    cancel.expect(200).await;
    call.expect(487).await;
    scene.bob.receive("CANCEL").await.respond(200, "OK").await;
    uas.respond(487, "Request Terminated").await;
    scene.bob.receive("ACK").await;
    scene.h.advance(HOP).await;
    assert_eq!(anchored.sessions().await, 0, "the CANCEL released it");
    anchored.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_rejected_setup_releases_the_session() {
    let anchored = Anchored::new("anchored-rejected", 8).await;
    let scene = &anchored.scene;
    let mut call =
        scene.alice.invite(&scene.bob).with_sdp(OFFER).through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    assert_eq!(anchored.sessions().await, 1, "the dialled call holds its session");
    uas.respond(486, "Busy Here").await;
    scene.bob.receive("ACK").await;
    call.expect(486).await;
    scene.h.advance(HOP).await;
    assert_eq!(anchored.sessions().await, 0, "the rejected setup released it");
    anchored.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_relay_with_no_session_to_grant_refuses_the_call_and_holds_nothing() {
    let anchored = Anchored::new("anchored-exhausted", 1).await;
    let scene = &anchored.scene;
    let mut call =
        scene.alice.invite(&scene.bob).with_sdp(OFFER).through(scene.b2bua.addr).send().await;
    let refused = call.expect(503).await;
    assert_eq!(refused.reason(), "Service Unavailable - no media relay session");
    scene.h.advance(HOP).await;
    assert_eq!(anchored.sessions().await, 0, "the side A allocated is released");
    assert_eq!(anchored.relay.status().await.unwrap().counters.free_pairs, 1);
    anchored.finish().await;
}
