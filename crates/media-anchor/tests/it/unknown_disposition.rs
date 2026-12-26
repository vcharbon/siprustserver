//! A session description the caller requires under a disposition the stack
//! does not serve for one (RFC 3261 §8.2.3, §20.11, RFC 5621 §8.4), on an
//! anchored call: the request that could offer or answer with it is refused 415 and
//! reaches no callee, so no party reads an address past the relay; the
//! dialog it was sent in goes on as it was.

use media_relay_core::Side;
use scenario_harness::callflow;
use sip_message::generators::InDialogMethod;

use crate::scene::{Anchored, ALICE_MEDIA, ANSWER, HOP, OFFER};

/// Alice's next description, received at an address of her own.
const MOVED: &str = "v=0\r\no=alice 2890844526 2890844527 IN IP4 192.0.2.10\r\ns=-\r\n\
                     c=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 49180 RTP/AVP 0\r\n";

/// The type of a body [`framed`] gives.
const FRAMED: &str = "multipart/mixed;boundary=fr";

/// `sdp` as a part of its own, disposed `disposition`, after a text part.
fn framed(disposition: &str, sdp: &str) -> Vec<u8> {
    format!(
        "--fr\r\nContent-Type: text/plain\r\n\r\nhello\r\n\
         --fr\r\nContent-Type: application/sdp\r\n\
         Content-Disposition: {disposition}\r\n\r\n{sdp}\r\n--fr--\r\n"
    )
    .into_bytes()
}

/// Bob received nothing within `scene`'s next hops.
async fn nothing_reaches_bob(anchored: &Anchored, what: &str) {
    anchored.scene.h.advance(HOP * 5).await;
    let at_bob = anchored.scene.bob.take_queued().await;
    assert!(at_bob.is_none(), "{what} reached the callee: {at_bob:?}");
}

/// Alice's INVITE typed `content_type` holding `body`, disposed
/// `disposition` where the message states one, draws 415 and no callee.
async fn an_invite_is_refused(
    name: &str,
    content_type: &str,
    disposition: Option<&str>,
    body: Vec<u8>,
) {
    let anchored = Anchored::new(name, 8).await;
    let scene = &anchored.scene;
    let invite = scene.alice.invite(&scene.bob).through(scene.b2bua.addr);
    let mut invite = invite.with_body(content_type, body);
    if let Some(disposition) = disposition {
        invite = invite.with_header("Content-Disposition", disposition);
    }
    let mut call = invite.send().await;
    nothing_reaches_bob(&anchored, "the INVITE").await;
    call.expect(415).await;
    assert_eq!(anchored.sessions_allocated(), 0, "no relay session is opened for it");
    anchored.finish().await;
}

#[tokio::test(start_paused = true)]
async fn an_invite_requiring_an_unknown_disposition_is_refused() {
    let disposition = Some("x-none;handling=required");
    let body = OFFER.as_bytes().to_vec();
    an_invite_is_refused("disposition-required", "application/sdp", disposition, body).await;
}

#[tokio::test(start_paused = true)]
async fn an_unknown_disposition_stating_no_handling_is_refused() {
    let body = OFFER.as_bytes().to_vec();
    an_invite_is_refused("disposition-no-handling", "application/sdp", Some("x-none"), body).await;
}

/// A disposition registered for other content is not served for a session
/// description: no party reads it from there.
#[tokio::test(start_paused = true)]
async fn a_description_under_a_disposition_of_other_content_is_refused() {
    for disposition in ["render", "attachment", "inline", "signal", "icon", "alert"] {
        let body = OFFER.as_bytes().to_vec();
        let name = format!("disposition-{disposition}");
        an_invite_is_refused(&name, "application/sdp", Some(disposition), body).await;
        let stated = format!("{disposition};handling=required");
        an_invite_is_refused(&format!("{name}-framed"), FRAMED, None, framed(&stated, OFFER)).await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_framed_description_of_an_unknown_disposition_is_refused() {
    let body = framed("x-none;handling=required", OFFER);
    an_invite_is_refused("disposition-framed", FRAMED, None, body).await;
}

/// A re-INVITE, then an UPDATE: each is refused, bob sees neither, the relay
/// hears alice where it did, and the call ends by her BYE.
#[tokio::test(start_paused = true)]
async fn a_later_offer_of_an_unknown_disposition_is_refused_and_the_call_goes_on() {
    let anchored = Anchored::new("disposition-later-offers", 8).await;
    let scene = &anchored.scene;
    let mut dialog = callflow::Call::new(&scene.alice, &scene.bob, scene.b2bua.addr)
        .offer(OFFER)
        .answer(ANSWER)
        .establish()
        .await;
    let reinvite = dialog.send_request(InDialogMethod::Invite);
    let reinvite = reinvite.with_body("application/sdp", MOVED.as_bytes().to_vec());
    let reinvite = reinvite.with_header("Content-Disposition", "x-none;handling=required");
    let mut reinvite = reinvite.send_cancellable().await;
    nothing_reaches_bob(&anchored, "the re-INVITE").await;
    reinvite.expect(415).await;

    let update = dialog.send_request(InDialogMethod::Update);
    let update = update.with_body("application/sdp", MOVED.as_bytes().to_vec());
    let update = update.with_header("Content-Disposition", "x-none;handling=required");
    let mut update = update.send().await;
    nothing_reaches_bob(&anchored, "the UPDATE").await;
    update.expect(415).await;

    assert_eq!(anchored.stated(Side::A).await, Some(ALICE_MEDIA.parse().unwrap()));
    scene.hangup(&mut dialog).await;
    anchored.finish().await;
}

/// A PRACK so refused leaves the provisional to acknowledge: alice's next
/// one, with no body, reaches bob, and the call is answered.
#[tokio::test(start_paused = true)]
async fn a_prack_of_an_unknown_disposition_is_refused_and_the_next_one_acknowledges() {
    let anchored = Anchored::new("disposition-prack", 8).await;
    let scene = &anchored.scene;
    let invite = scene.alice.invite(&scene.bob).with_sdp(OFFER);
    let invite = invite.with_header("Supported", "100rel").through(scene.b2bua.addr);
    let mut call = invite.send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(183, "Session Progress").reliable(1).with_sdp(ANSWER).await;
    let shown = call.expect(183).await;

    let body = Some((FRAMED.to_string(), framed("x-none;handling=required", MOVED)));
    let (mut refused, _) = call.try_prack_carrying(&shown, body).await.unwrap();
    scene.h.advance(HOP * 2).await;
    let at_bob = scene.bob.take_queued().await;
    assert!(at_bob.is_none(), "the PRACK reached the callee: {at_bob:?}");
    refused.expect(415).await;

    let (mut prack, _) = call.try_prack_carrying(&shown, None).await.unwrap();
    scene.bob.receive("PRACK").await.respond(200, "OK").await;
    prack.expect(200).await;
    uas.respond(200, "OK").await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    scene.bob.receive("ACK").await;
    scene.hangup(&mut dialog).await;
    anchored.finish().await;
}
