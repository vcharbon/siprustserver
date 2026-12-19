//! Early media on an anchored call: the callee's description in a 183 that
//! is not reliable takes effect as it crosses in the initial INVITE's
//! exchange, so the callee's audio reaches the caller, and the caller's the
//! callee, through the relay before the 200.

use media_harness::ClipName;
use media_relay_core::Side;
use scenario_harness::WaiverScope;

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

/// A 183 stating `P-Early-Media: <direction>` (RFC 5009, from the callee's
/// view) lets early media cross only that way until the 200, after which the
/// descriptions' own directions hold alone and both ways cross: before the
/// 200, alice and bob hear `early`, alice's clip first. Both speak before
/// the 200 whatever the header lets through: where it closes a way, the
/// packets sent that way break the media rules' direction, on purpose.
async fn early_media_stating(
    name: &str,
    direction: &str,
    early: (Option<ClipName>, Option<ClipName>),
) {
    let anchored = Anchored::new(name, 8).await;
    let scene = &anchored.scene;
    let why = "the party sends early media that P-Early-Media closes";
    if matches!(direction, "recvonly" | "inactive") {
        scene.h.waive(WaiverScope::rule("media-direction", why).on_party("bob-media"));
    }
    if matches!(direction, "sendonly" | "inactive") {
        scene.h.waive(WaiverScope::rule("media-direction", why).on_party("alice-media"));
    }
    let alice = anchored.player("alice-media", ALICE_MEDIA).await;
    let bob = anchored.player("bob-media", BOB_MEDIA).await;
    let mut call =
        scene.alice.invite(&scene.bob).with_sdp(OFFER).through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(183, "Session Progress")
        .with_header("P-Early-Media", direction)
        .with_sdp(ANSWER)
        .await;
    call.expect(183).await;
    scene.h.advance(HOP).await;
    assert_eq!(anchored.exchange(&alice, &bob).await, early, "before the 200");

    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    scene.bob.receive("ACK").await;
    scene.h.advance(HOP).await;
    let answered = anchored.exchange(&alice, &bob).await;
    assert_eq!(answered, (Some(ClipName::Bob), Some(ClipName::Alice)), "after the 200");
    alice.stop().await;
    bob.stop().await;
    scene.hangup(&mut dialog).await;
    anchored.finish().await;
}

#[tokio::test(start_paused = true)]
async fn early_media_sendonly_crosses_toward_the_caller_only() {
    let early = (Some(ClipName::Bob), None);
    early_media_stating("anchored-early-media-sendonly", "sendonly", early).await;
}

#[tokio::test(start_paused = true)]
async fn early_media_recvonly_crosses_toward_the_callee_only() {
    let early = (None, Some(ClipName::Alice));
    early_media_stating("anchored-early-media-recvonly", "recvonly", early).await;
}

#[tokio::test(start_paused = true)]
async fn early_media_inactive_crosses_neither_way() {
    early_media_stating("anchored-early-media-inactive", "inactive", (None, None)).await;
}
