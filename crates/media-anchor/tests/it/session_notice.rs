//! An anchored call whose relay session the relay lets go on its own: the
//! relay's notice of the session gone, carrying the session's name and the
//! notice address the B2BUA stated, reaches the B2BUA, and the call ends at
//! once, with no far address of its own answered not held: a BYE on each
//! confirmed leg, a CANCEL on a ringing leg (RFC 3261 §9.1) and a 503 to a
//! caller not yet answered (ADR-0022). The call's own release then finds
//! nothing held.

use b2bua::anchor::AnchorPort;
use call::TerminationCause;

use crate::scene::{Anchored, HOP, OFFER};
use crate::session_gone::{assert_ended, established};

/// The relay lets the answered call's session go: each party gets a BYE and
/// answers it, the record closes on the stack's own end, its reason naming
/// the session gone, and the relay holds nothing once the call's release
/// is sent.
#[tokio::test(start_paused = true)]
async fn a_session_the_relay_lets_go_mid_call_ends_the_call_with_a_bye_to_each_party() {
    let anchored = Anchored::new("anchored-notice-mid-call", 8).await;
    let scene = &anchored.scene;
    let _dialog = established(&anchored).await;
    scene.h.advance(HOP).await;
    assert!(anchored.relay.expire(anchored.session()).await.unwrap());

    scene.bob.receive("BYE").await.respond(200, "OK").await;
    scene.alice.receive("BYE").await.respond(200, "OK").await;
    scene.h.advance(HOP).await;
    let probe = anchored.anchor.probe().await.unwrap();
    assert!(probe.held.is_empty(), "{probe:?}");
    assert_eq!((probe.granted, probe.released), (1, 1), "the relay counts it released once");

    assert_ended(&anchored, TerminationCause::Supervisor);
    anchored.finish().await;
}

/// The relay lets the session go while bob rings: the B2BUA CANCELs him, his
/// INVITE ends 487, and alice, never answered, gets a 503.
#[tokio::test(start_paused = true)]
async fn a_session_the_relay_lets_go_while_the_callee_rings_cancels_him_and_answers_503() {
    let anchored = Anchored::new("anchored-notice-ringing", 8).await;
    let scene = &anchored.scene;
    let mut call =
        scene.alice.invite(&scene.bob).with_sdp(OFFER).through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    scene.h.advance(HOP).await;
    assert!(anchored.relay.expire(anchored.session()).await.unwrap());

    scene.bob.receive("CANCEL").await.respond(200, "OK").await;
    uas.respond(487, "Request Terminated").await;
    scene.bob.receive("ACK").await;
    call.expect(503).await;
    scene.h.advance(HOP).await;

    assert_ended(&anchored, TerminationCause::Admission);
    anchored.finish().await;
}
