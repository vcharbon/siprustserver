//! A re-INVITE on an anchored call whose offer moves the caller's media
//! port. Until the answer crosses, the session stays as it was (RFC 3264
//! §8.3.1): the relay still hears alice at her old address and sends to it.
//! The answer moves it to the new one; a refusal (RFC 3261 §14.1) leaves it
//! where it was.

use media_harness::ClipName;
use media_relay_core::Side;
use scenario_harness::callflow;

use crate::scene::{Anchored, ALICE_MEDIA, ANSWER, BOB_MEDIA, HOP, OFFER};

/// Alice's address once her re-offer is accepted.
const ALICE_MOVED: &str = "192.0.2.10:49180";
/// Alice's re-offer: her session's next version, received at [`ALICE_MOVED`].
const REOFFER: &str = "v=0\r\no=alice 2890844526 2890844527 IN IP4 192.0.2.10\r\ns=-\r\n\
                       c=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 49180 RTP/AVP 0\r\n";

/// Alice's offer after a refused [`REOFFER`]: her session's next version
/// again, received at [`ALICE_MEDIA`].
const REOFFER_AT_HOME: &str = "v=0\r\no=alice 2890844526 2890844528 IN IP4 192.0.2.10\r\ns=-\r\n\
                               c=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 49170 RTP/AVP 0\r\n";

/// Each party heard the other.
const BOTH_WAYS: (Option<ClipName>, Option<ClipName>) =
    (Some(ClipName::Bob), Some(ClipName::Alice));

#[tokio::test(start_paused = true)]
async fn an_accepted_reoffer_moves_the_callers_side_once_answered() {
    let anchored = Anchored::new("anchored-reoffer-accepted", 8).await;
    let scene = &anchored.scene;
    let mut dialog = callflow::Call::new(&scene.alice, &scene.bob, scene.b2bua.addr)
        .offer(OFFER)
        .answer(ANSWER)
        .establish()
        .await;
    let alice = anchored.talker("alice-media", ALICE_MEDIA).await;
    let moved = anchored.talker("alice-moved-media", ALICE_MOVED).await;
    let bob = anchored.talker("bob-media", BOB_MEDIA).await;
    assert_eq!(anchored.exchange(&alice, &bob).await, BOTH_WAYS, "before the re-offer");

    let mut reinvite = dialog.reinvite(Some(REOFFER)).await;
    let mut uas = scene.bob.receive("INVITE").await;
    scene.h.advance(HOP).await;
    assert_eq!(anchored.stated(Side::A).await, Some(ALICE_MEDIA.parse().unwrap()));
    assert_eq!(anchored.exchange(&alice, &bob).await, BOTH_WAYS, "between offer and answer");

    uas.respond(200, "OK").with_sdp(ANSWER).await;
    reinvite.expect(200).await;
    dialog.ack(None).await;
    scene.bob.receive("ACK").await;
    scene.h.advance(HOP).await;
    assert_eq!(anchored.stated(Side::A).await, Some(ALICE_MOVED.parse().unwrap()));
    assert_eq!(anchored.exchange(&moved, &bob).await, BOTH_WAYS, "once answered");

    alice.stop().await;
    moved.stop().await;
    bob.stop().await;
    scene.hangup(&mut dialog).await;
    anchored.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_refused_reoffer_leaves_the_callers_side_where_it_was() {
    let anchored = Anchored::new("anchored-reoffer-refused", 8).await;
    let scene = &anchored.scene;
    let mut dialog = callflow::Call::new(&scene.alice, &scene.bob, scene.b2bua.addr)
        .offer(OFFER)
        .answer(ANSWER)
        .establish()
        .await;
    let alice = anchored.talker("alice-media", ALICE_MEDIA).await;
    let bob = anchored.talker("bob-media", BOB_MEDIA).await;

    let mut reinvite = dialog.reinvite(Some(REOFFER)).await;
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(488, "Not Acceptable Here").await;
    scene.bob.receive("ACK").await;
    reinvite.expect(488).await;
    scene.h.advance(HOP).await;
    assert_eq!(anchored.stated(Side::A).await, Some(ALICE_MEDIA.parse().unwrap()));
    let call_ref = call::derive_call_ref("w0", dialog.call_id(), dialog.local_tag());
    let live = scene.b2bua.live_call(&call_ref).expect("the call goes on");
    let anchor = b2bua::anchor::anchor_of(&live).expect("the call holds its session");
    assert_eq!(anchor.offered, None, "the refusal dropped alice's offer");
    assert_eq!(anchored.exchange(&alice, &bob).await, BOTH_WAYS, "after the refusal");

    let mut next = dialog.reinvite(Some(REOFFER_AT_HOME)).await;
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    next.expect(200).await;
    dialog.ack(None).await;
    scene.bob.receive("ACK").await;
    scene.h.advance(HOP).await;
    assert_eq!(anchored.stated(Side::A).await, Some(ALICE_MEDIA.parse().unwrap()));
    assert_eq!(anchored.exchange(&alice, &bob).await, BOTH_WAYS, "after the next exchange");

    alice.stop().await;
    bob.stop().await;
    scene.hangup(&mut dialog).await;
    anchored.finish().await;
}

/// A provisional that is not reliable previews the answer to a re-INVITE
/// and answers nothing (RFC 3262 §1): the 488 after it still leaves the
/// caller's side where it was.
#[tokio::test(start_paused = true)]
async fn a_reoffer_previewed_by_an_unreliable_183_then_refused_leaves_the_callers_side() {
    let anchored = Anchored::new("anchored-reoffer-183-refused", 8).await;
    let scene = &anchored.scene;
    let mut dialog = callflow::Call::new(&scene.alice, &scene.bob, scene.b2bua.addr)
        .offer(OFFER)
        .answer(ANSWER)
        .establish()
        .await;
    let alice = anchored.talker("alice-media", ALICE_MEDIA).await;
    let bob = anchored.talker("bob-media", BOB_MEDIA).await;

    let mut reinvite = dialog.reinvite(Some(REOFFER)).await;
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(183, "Session Progress").with_sdp(ANSWER).await;
    reinvite.expect(183).await;
    scene.h.advance(HOP).await;
    assert_eq!(anchored.stated(Side::A).await, Some(ALICE_MEDIA.parse().unwrap()), "previewed");

    uas.respond(488, "Not Acceptable Here").await;
    scene.bob.receive("ACK").await;
    reinvite.expect(488).await;
    scene.h.advance(HOP).await;
    assert_eq!(anchored.stated(Side::A).await, Some(ALICE_MEDIA.parse().unwrap()), "refused");
    assert_eq!(anchored.exchange(&alice, &bob).await, BOTH_WAYS, "after the refusal");

    alice.stop().await;
    bob.stop().await;
    scene.hangup(&mut dialog).await;
    anchored.finish().await;
}
