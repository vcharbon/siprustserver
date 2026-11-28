//! Early media on an anchored call: the callee's description in a 183 that
//! is not reliable takes effect as it crosses in the initial INVITE's
//! exchange, so the callee's audio reaches the caller, and the caller's the
//! callee, through the relay before the 200.

use media_harness::ClipName;
use media_relay_core::Side;

use crate::scene::{Anchored, ALICE_MEDIA, ANSWER, BOB_MEDIA, HOP, OFFER};

#[tokio::test(start_paused = true)]
async fn an_opening_183_with_a_description_carries_early_media_both_ways() {
    let anchored = Anchored::new("anchored-early-media", 8).await;
    let scene = &anchored.scene;
    let alice = anchored.player("alice-media", ALICE_MEDIA).await;
    let bob = anchored.player("bob-media", BOB_MEDIA).await;
    let mut call =
        scene.alice.invite(&scene.bob).with_sdp(OFFER).through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(183, "Session Progress").with_sdp(ANSWER).await;
    call.expect(183).await;
    scene.h.advance(HOP).await;
    assert_eq!(anchored.stated(Side::B).await, Some(BOB_MEDIA.parse().unwrap()));
    let early = anchored.exchange(&alice, &bob).await;
    assert_eq!(early, (Some(ClipName::Bob), Some(ClipName::Alice)), "before the 200");

    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    scene.bob.receive("ACK").await;
    alice.stop().await;
    bob.stop().await;
    scene.hangup(&mut dialog).await;
    scene.h.advance(HOP).await;
    assert_eq!(anchored.sessions().await, 0);
    anchored.finish().await;
}
