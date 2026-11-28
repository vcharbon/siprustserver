//! Every end of an anchored call releases its relay session: a BYE from the
//! callee, a CANCEL before the answer, a rejected setup; and a relay with no
//! session to grant refuses the call with a 503 and holds nothing.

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
    assert_eq!(refused.reason(), b2bua::anchor::NO_ANCHOR_REASON);
    scene.h.advance(HOP).await;
    assert_eq!(anchored.sessions().await, 0, "the side A allocated is released");
    assert_eq!(anchored.relay.status().await.unwrap().counters.free_pairs, 1);
    anchored.finish().await;
}
