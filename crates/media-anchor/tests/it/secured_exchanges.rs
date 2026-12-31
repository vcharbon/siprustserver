//! Offers and answers of secured parties in the messages nothing can refuse
//! (a reliable provisional, a PRACK, a 2xx, an ACK): a party that keeps to
//! the negotiation keeps the call up, one that breaks it ends it.

use std::time::Duration;

use b2bua::anchor::{AnchorSideId, MediaSecurity};
use b2bua_harness::stated_by_response;
use sip_message::generators::InDialogMethod;

use crate::reoffer::REOFFER;
use crate::scene::{ANSWER, HOP, OFFER};
use crate::secured::{
    every_suite, key, keyed, line, secured_caller, securing, stated, under, Secured, GCM_128,
};

/// Bob's description, its version the `nth` after his first.
fn bobs(nth: u64) -> String {
    ANSWER.replace("2808844564 IN", &format!("{} IN", 2_808_844_564 + nth))
}

/// Both parties secured under the second suite, offered to alice under tag 2
/// and stated alone under tag 1 once it is chosen: an offer in a reliable
/// 183 answered in her PRACK, bob's UPDATE, his offerless re-INVITE, then a
/// keepalive each way. The relay holds the keys agreed throughout.
#[tokio::test(start_paused = true)]
async fn parties_that_keep_to_the_negotiation_keep_the_call_up() {
    let both = MediaSecurity { caller: every_suite(), callee: every_suite() };
    let secured = Secured::new("secured-exchanges", both).await;
    let scene = &secured.anchored.scene;
    let (hers, his) = (key(GCM_128, 0x10), key(GCM_128, 0x60));
    let by_alice = |sdp: &str, tag: u32| securing(sdp, &[line(tag, GCM_128, &hers)]);
    let by_bob = |nth: u64| securing(&bobs(nth), &[line(1, GCM_128, &his)]);

    let invite = scene.alice.invite(&scene.bob).with_header("Supported", "100rel");
    let mut call = invite.through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(183, "Session Progress").with_sdp(&by_bob(0)).reliable(1).await;
    let shown = call.expect(183).await;
    let rseq = stated_by_response(&shown, "RSeq").expect("alice offered 100rel");
    let rack = format!("{rseq} {} INVITE", call.invite_cseq());
    let prack = call.send_request(InDialogMethod::Prack);
    let prack = prack.with_to_tag(shown.to().tag().expect("a tag")).with_rack(&rack);
    let mut prack = prack.with_sdp(&by_alice(OFFER, 2)).send().await;
    let mut asked = scene.bob.receive("PRACK").await;
    let ours = secured.port.granted(AnchorSideId::Callee);
    let alone = under(&[line(1, GCM_128, &ours[1])]);
    assert_eq!(stated(asked.request().body()), alone, "the PRACK");
    asked.respond(200, "OK").await;
    prack.expect(200).await;
    uas.respond(200, "OK").await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    scene.bob.receive("ACK").await;

    let mut bobs_dialog = uas.dialog();
    let mut update = bobs_dialog.request(InDialogMethod::Update, Some(&by_bob(1))).await;
    let mut asked = scene.alice.receive("UPDATE").await;
    asked.respond(200, "OK").with_sdp(&by_alice(REOFFER, 1)).await;
    assert_eq!(stated(update.expect(200).await.body()), alone, "the UPDATE's answer");

    let mut reinvite = bobs_dialog.reinvite(None).await;
    let mut asked = scene.alice.receive("INVITE").await;
    asked.respond(200, "OK").with_sdp(&by_alice(REOFFER, 1)).await;
    assert_eq!(stated(reinvite.expect(200).await.body()), alone, "the offer in the 200");
    bobs_dialog.ack(Some(&by_bob(1))).await;
    scene.alice.receive("ACK").await;

    scene.h.advance(Duration::from_secs(31)).await;
    scene.alice.receive("OPTIONS").await.respond(200, "OK").await;
    scene.bob.receive("OPTIONS").await.respond(200, "OK").await;
    scene.h.advance(HOP).await;
    let hers_told = secured.port.granted(AnchorSideId::Caller);
    let told = |side| secured.port.told(side).last().cloned();
    assert_eq!(told(AnchorSideId::Caller), Some(keyed(&hers, &hers_told[1])));
    assert_eq!(told(AnchorSideId::Callee), Some(keyed(&his, &ours[1])));
    scene.hangup(&mut dialog).await;
    secured.finish().await;
}

/// A secured caller answers in the clear, in her PRACK, the offer of bob's
/// reliable 183: her PRACK is answered, and the call ends.
#[tokio::test(start_paused = true)]
async fn a_prack_that_breaks_the_negotiation_ends_the_call() {
    let secured = Secured::new("secured-failed-prack", secured_caller()).await;
    let scene = &secured.anchored.scene;
    let invite = scene.alice.invite(&scene.bob).with_header("Supported", "100rel");
    let mut call = invite.through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(183, "Session Progress").with_sdp(ANSWER).reliable(1).await;
    let shown = call.expect(183).await;
    let rseq = stated_by_response(&shown, "RSeq").expect("alice offered 100rel");
    let rack = format!("{rseq} {} INVITE", call.invite_cseq());
    let prack = call.send_request(InDialogMethod::Prack);
    let prack = prack.with_to_tag(shown.to().tag().expect("a tag")).with_rack(&rack);
    let mut prack = prack.with_sdp(OFFER).send().await;
    prack.expect(200).await;
    scene.bob.receive("PRACK").await.respond(200, "OK").await;
    scene.bob.receive("CANCEL").await.respond(200, "OK").await;
    uas.respond(487, "Request Terminated").await;
    scene.bob.receive("ACK").await;
    call.expect(503).await;
    assert_eq!(secured.port.told(AnchorSideId::Caller), []);
    let alice = scene.alice.addr();
    secured.finish_answered_in_the_clear_by(alice).await;
}
