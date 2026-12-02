//! An offer stating its stream at an IPv6 address, toward a relay whose side
//! facing its author has an IPv4 address only: the relay could not send that
//! party its media, so the offer is refused 488 (RFC 3261 §21.4.26) and not
//! relayed. The caller's initial offer is refused before any leg is dialled,
//! the session the relay granted released; an offer inside the dialog is
//! refused and the dialog goes on as it was (RFC 3261 §14.2, RFC 3311 §5.2).

use std::time::Duration;

use media_relay_core::Side;
use scenario_harness::callflow;
use sip_message::generators::InDialogMethod;

use crate::scene::{Anchored, ALICE_MEDIA, ANSWER, HOP, OFFER};

/// Alice's offer: one PCMU stream at an RFC 3849 address.
const OFFER_V6: &str = "v=0\r\no=alice 2890844526 2890844526 IN IP6 2001:db8::10\r\ns=-\r\n\
                        c=IN IP6 2001:db8::10\r\nt=0 0\r\nm=audio 49170 RTP/AVP 0\r\n";

/// Alice's offer moving her stream onto an RFC 3849 address, inside the
/// dialog: her origin stays as it was (RFC 4566 §5.2).
const REOFFER_V6: &str = "v=0\r\no=alice 2890844526 2890844527 IN IP4 192.0.2.10\r\ns=-\r\n\
                          c=IN IP6 2001:db8::10\r\nt=0 0\r\nm=audio 49170 RTP/AVP 0\r\n";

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

#[tokio::test(start_paused = true)]
async fn an_ipv6_reinvite_toward_an_ipv4_side_is_refused_488_and_the_dialog_goes_on() {
    let anchored = Anchored::new("anchored-ipv6-reinvite-refused", 8).await;
    let scene = &anchored.scene;
    let mut dialog = callflow::Call::new(&scene.alice, &scene.bob, scene.b2bua.addr)
        .offer(OFFER)
        .answer(ANSWER)
        .establish()
        .await;
    let mut reinvite = dialog.reinvite(Some(REOFFER_V6)).await;
    reinvite.expect(488).await;
    scene.h.advance(HOP).await;
    assert_eq!(anchored.stated(Side::A).await, Some(ALICE_MEDIA.parse().unwrap()), "unmoved");
    scene.hangup(&mut dialog).await;
    anchored.finish().await;
}

#[tokio::test(start_paused = true)]
async fn an_ipv6_update_toward_an_ipv4_side_is_refused_488_and_the_dialog_goes_on() {
    let anchored = Anchored::new("anchored-ipv6-update-refused", 8).await;
    let scene = &anchored.scene;
    let mut dialog = callflow::Call::new(&scene.alice, &scene.bob, scene.b2bua.addr)
        .offer(OFFER)
        .answer(ANSWER)
        .establish()
        .await;
    let mut update = dialog.request(InDialogMethod::Update, Some(REOFFER_V6)).await;
    update.expect(488).await;
    scene.h.advance(HOP).await;
    assert_eq!(anchored.stated(Side::A).await, Some(ALICE_MEDIA.parse().unwrap()), "unmoved");
    scene.hangup(&mut dialog).await;
    anchored.finish().await;
}
