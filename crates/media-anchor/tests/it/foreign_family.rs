//! An offer stating its stream at an IPv6 address, toward a relay whose side
//! facing its author has an IPv4 address only: the relay could not send that
//! party its media, so the offer is refused 488 (RFC 3261 §21.4.26) and not
//! relayed. The caller's initial offer is refused before any leg is dialled,
//! the session the relay granted released; an offer inside the dialog, from
//! either party, is refused and the dialog goes on as it was (RFC 3261
//! §14.2, RFC 3311 §5.2): its media flows, and its next offer is relayed.

use std::time::Duration;

use media_harness::player::{Script, Verb};
use media_harness::ClipName;
use media_relay_core::Side;
use scenario_harness::{callflow, Transaction, WaiverScope};
use sip_message::generators::InDialogMethod;

use crate::scene::{Anchored, ALICE_MEDIA, ANSWER, BOB_MEDIA, HOP, OFFER, SIDE_A};

/// Alice's offer: one PCMU stream at an RFC 3849 address.
const OFFER_V6: &str = "v=0\r\no=alice 2890844526 2890844526 IN IP6 2001:db8::10\r\ns=-\r\n\
                        c=IN IP6 2001:db8::10\r\nt=0 0\r\nm=audio 49170 RTP/AVP 0\r\n";

/// Alice's offer moving her stream onto an RFC 3849 address, inside the
/// dialog: her origin stays as it was (RFC 4566 §5.2).
const REOFFER_V6: &str = "v=0\r\no=alice 2890844526 2890844527 IN IP4 192.0.2.10\r\ns=-\r\n\
                          c=IN IP6 2001:db8::10\r\nt=0 0\r\nm=audio 49170 RTP/AVP 0\r\n";

/// Alice's offer after a refused [`REOFFER_V6`]: her session's next version,
/// received at [`ALICE_MEDIA`].
const REOFFER_AT_HOME: &str = "v=0\r\no=alice 2890844526 2890844528 IN IP4 192.0.2.10\r\ns=-\r\n\
                               c=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 49170 RTP/AVP 0\r\n";

/// Bob's offer moving his stream onto an RFC 3849 address, inside the
/// dialog: his origin stays as it was.
const BOB_REOFFER_V6: &str = "v=0\r\no=bob 2808844564 2808844565 IN IP4 198.51.100.20\r\ns=-\r\n\
                              c=IN IP6 2001:db8::20\r\nt=0 0\r\nm=audio 5004 RTP/AVP 0\r\n";

/// Bob's answer moving his stream onto an RFC 3849 address, inside the
/// dialog.
const BOB_ANSWER_V6: &str = "v=0\r\no=bob 2808844564 2808844565 IN IP4 198.51.100.20\r\ns=-\r\n\
                             c=IN IP6 2001:db8::20\r\nt=0 0\r\nm=audio 5004 RTP/AVP 0\r\n";

/// Bob's answer after [`BOB_ANSWER_V6`], received at [`BOB_MEDIA`] again.
const BOB_ANSWER_AT_HOME: &str = "v=0\r\no=bob 2808844564 2808844566 IN IP4 198.51.100.20\r\n\
                                  s=-\r\nc=IN IP4 198.51.100.20\r\nt=0 0\r\nm=audio 5004 RTP/AVP 0\r\n";

/// Each party heard the other.
const BOTH_WAYS: (Option<ClipName>, Option<ClipName>) =
    (Some(ClipName::Bob), Some(ClipName::Alice));

#[tokio::test(start_paused = true)]
async fn an_ipv6_offer_toward_an_ipv4_side_is_refused_488_and_its_session_released() {
    let anchored = Anchored::new("anchored-ipv6-offer-refused", 8).await;
    let scene = &anchored.scene;
    let mut call =
        scene.alice.invite(&scene.bob).with_sdp(OFFER_V6).through(scene.b2bua.addr).send().await;
    call.expect(488).await;
    scene.h.advance(HOP).await;
    scene.h.advance(Duration::from_secs(1)).await;
    assert_eq!(anchored.sessions().await, 0, "the session granted is released");
    anchored.finish().await;
}

/// An answered call between alice and bob, the refusal of alice's in-dialog
/// `method` offer of [`REOFFER_V6`], and the dialog after it: both media
/// ways, then her next offer relayed and answered.
async fn alices_ipv6_reoffer_is_refused(name: &str, method: InDialogMethod) {
    let anchored = Anchored::new(name, 8).await;
    let scene = &anchored.scene;
    let mut dialog = callflow::Call::new(&scene.alice, &scene.bob, scene.b2bua.addr)
        .offer(OFFER)
        .answer(ANSWER)
        .establish()
        .await;
    let alice = anchored.player("alice-media", ALICE_MEDIA).await;
    let bob = anchored.player("bob-media", BOB_MEDIA).await;

    if matches!(method, InDialogMethod::Update) {
        dialog.request(InDialogMethod::Update, Some(REOFFER_V6)).await.expect(488).await;
    } else {
        dialog.reinvite(Some(REOFFER_V6)).await.expect(488).await;
    }
    scene.h.advance(HOP).await;
    assert_eq!(anchored.stated(Side::A).await, Some(ALICE_MEDIA.parse().unwrap()), "unmoved");
    assert_eq!(anchored.exchange(&alice, &bob).await, BOTH_WAYS, "after the refusal");

    let mut next = dialog.reinvite(Some(REOFFER_AT_HOME)).await;
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    next.expect(200).await;
    dialog.ack(None).await;
    scene.bob.receive("ACK").await;
    scene.h.advance(HOP).await;
    assert_eq!(anchored.exchange(&alice, &bob).await, BOTH_WAYS, "after the next exchange");

    alice.stop().await;
    bob.stop().await;
    scene.hangup(&mut dialog).await;
    anchored.finish().await;
}

#[tokio::test(start_paused = true)]
async fn an_ipv6_reinvite_toward_an_ipv4_side_is_refused_488_and_the_dialog_goes_on() {
    alices_ipv6_reoffer_is_refused("anchored-ipv6-reinvite-refused", InDialogMethod::Invite).await;
}

#[tokio::test(start_paused = true)]
async fn an_ipv6_update_toward_an_ipv4_side_is_refused_488_and_the_dialog_goes_on() {
    alices_ipv6_reoffer_is_refused("anchored-ipv6-update-refused", InDialogMethod::Update).await;
}

/// Alice's re-INVITE of `offer`, answered 200 by bob with `answer`, ACKed:
/// the transaction of the B2BUA's re-INVITE bob answered.
async fn reinvited(
    anchored: &Anchored,
    dialog: &mut scenario_harness::Dialog,
    offer: &str,
    answer: &str,
) -> Transaction {
    let scene = &anchored.scene;
    let mut reinvite = dialog.reinvite(Some(offer)).await;
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(answer).await;
    reinvite.expect(200).await;
    dialog.ack(None).await;
    scene.bob.receive("ACK").await;
    scene.h.advance(HOP).await;
    uas.transaction()
}

/// An answer at an IPv6 address toward an IPv4 relay side is no offer to
/// refuse: the callee side is closed, the closing counted, and the call
/// goes on. Alice's media reaches no one on the closed side, a stream of
/// its own; bob's next answer at an IPv4 address opens it, both media ways,
/// hers a new stream. The media rules hold bob's IPv6 answer in force, so
/// the measure counts the 2 s the relay keeps of that stream, past its
/// window, charged to the relay as `cut-at-start`, none of it forwarded:
/// waived on that stream up to bob's answer that opens the side reaching
/// the B2BUA.
#[tokio::test(start_paused = true)]
async fn an_ipv6_answer_toward_an_ipv4_side_closes_it_and_the_call_goes_on() {
    let anchored = Anchored::new("anchored-ipv6-answer-closes", 8).await;
    let scene = &anchored.scene;
    let mut dialog = callflow::Call::new(&scene.alice, &scene.bob, scene.b2bua.addr)
        .offer(OFFER)
        .answer(ANSWER)
        .establish()
        .await;
    let alice = anchored.player("alice-media", ALICE_MEDIA).await;
    let bob = anchored.player("bob-media", BOB_MEDIA).await;
    assert_eq!(anchored.exchange(&alice, &bob).await, BOTH_WAYS, "before");

    let next = OFFER.replace("2890844526 2890844526", "2890844526 2890844527");
    reinvited(&anchored, &mut dialog, &next, BOB_ANSWER_V6).await;
    let closed: std::net::SocketAddr = "0.0.0.0:9".parse().unwrap();
    assert_eq!(anchored.stated(Side::B).await, Some(closed), "the callee side closed");
    assert_eq!(scene.b2bua.metrics().anchor_sides_closed_total(), 1, "the closing counted");
    let heard_before = bob.heard().pcm.len();
    let clip = media_harness::reference_clip(ClipName::Alice);
    let said =
        alice.play(Script::new().then(Verb::Restart).then(Verb::Say(clip)), anchored.at(SIDE_A));
    scene.h.advance(Duration::from_secs(2)).await;
    said.await.unwrap();
    scene.h.advance(HOP * 2).await;
    assert_eq!(bob.heard().pcm.len(), heard_before, "nothing crosses the closed side");

    let opening = reinvited(&anchored, &mut dialog, REOFFER_AT_HOME, BOB_ANSWER_AT_HOME).await;
    let why = "the media rules hold bob's IPv6 answer in force on a side the core closed";
    let waiver = WaiverScope::rule("media-pass-through", why).on_party("relay");
    scene.h.waive(waiver.cut_until_answered(opening).on_stream(alice.ssrc()));
    alice.play(Script::new().then(Verb::Restart), anchored.at(SIDE_A)).await.unwrap();
    assert_eq!(anchored.stated(Side::B).await, Some(BOB_MEDIA.parse().unwrap()), "opened");
    assert_eq!(anchored.exchange(&alice, &bob).await, BOTH_WAYS, "after the opening");

    alice.stop().await;
    bob.stop().await;
    scene.hangup(&mut dialog).await;
    anchored.finish().await;
}

#[tokio::test(start_paused = true)]
async fn the_callees_ipv6_reinvite_toward_an_ipv4_side_is_refused_488_and_the_dialog_goes_on() {
    let anchored = Anchored::new("anchored-callee-ipv6-reinvite-refused", 8).await;
    let scene = &anchored.scene;
    let mut call =
        scene.alice.invite(&scene.bob).with_sdp(OFFER).through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    call.ack().await;
    scene.bob.receive("ACK").await;
    let alice = anchored.player("alice-media", ALICE_MEDIA).await;
    let bob = anchored.player("bob-media", BOB_MEDIA).await;

    let mut bobs = uas.dialog();
    bobs.reinvite(Some(BOB_REOFFER_V6)).await.expect(488).await;
    scene.h.advance(HOP).await;
    assert_eq!(anchored.stated(Side::B).await, Some(BOB_MEDIA.parse().unwrap()), "unmoved");
    assert_eq!(anchored.exchange(&alice, &bob).await, BOTH_WAYS, "after the refusal");

    alice.stop().await;
    bob.stop().await;
    let mut bye = bobs.bye().await;
    scene.alice.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    scene.h.advance(HOP).await;
    anchored.finish().await;
}
