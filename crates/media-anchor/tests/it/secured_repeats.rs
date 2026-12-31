//! A message a secured party repeats (RFC 3261 §13.2.2.4) once the exchange
//! moved on: it breaks no negotiation.

use b2bua::anchor::AnchorSideId;

use crate::reoffer::REOFFER;
use crate::scene::{ANSWER, HOP, OFFER};
use crate::secured::{key, keyed, line, secured_caller, securing, Secured, SHA1_80};

/// A secured caller's ACK, which took a line of the first offer made to her,
/// arrives again after a later offer that states her suite alone, under
/// another tag: the call goes on.
#[tokio::test(start_paused = true)]
async fn an_ack_repeated_past_a_later_offer_leaves_the_call_up() {
    let secured = Secured::new("secured-ack-repeated", secured_caller()).await;
    let scene = &secured.anchored.scene;
    let mut call = scene.alice.invite(&scene.bob).through(scene.b2bua.addr).send().await;
    let invited = call.invite_cseq();
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let hers = key(SHA1_80, 0x10);
    let answer = securing(OFFER, &[line(3, SHA1_80, &hers)]);
    let mut dialog = call.ack_with(Some(&answer)).await;
    scene.bob.receive("ACK").await;
    let mut bobs = uas.dialog();
    let offer = ANSWER.replace("2808844564 IN", "2808844565 IN");
    let mut reinvite = bobs.reinvite(Some(&offer)).await;
    let mut uas = scene.alice.receive("INVITE").await;
    dialog.ack_for(invited, Some(&answer)).await;
    scene.h.advance(HOP).await;
    let again = securing(REOFFER, &[line(1, SHA1_80, &hers)]);
    uas.respond(200, "OK").with_sdp(&again).await;
    reinvite.expect(200).await;
    bobs.ack(None).await;
    scene.alice.receive("ACK").await;
    scene.h.advance(HOP).await;
    let ours = secured.port.granted(AnchorSideId::Caller);
    assert_eq!(secured.port.told(AnchorSideId::Caller).last(), Some(&keyed(&hers, &ours[2])));
    scene.hangup(&mut dialog).await;
    secured.finish().await;
}
