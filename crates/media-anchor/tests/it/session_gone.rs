//! An anchored call whose relay session goes in mid-call, released by
//! another hand than the call's: the far address the call states next is
//! answered not held and creates nothing, and so is the call's own release
//! at its end. Neither is a refusal: the call ends as any other.

use scenario_harness::callflow;

use crate::scene::{Anchored, ANSWER, HOP, OFFER};

/// Alice's re-offer: her session's next version, received at a new port.
const REOFFER: &str = "v=0\r\no=alice 2890844526 2890844527 IN IP4 192.0.2.10\r\ns=-\r\n\
                       c=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 49180 RTP/AVP 0\r\n";

#[tokio::test(start_paused = true)]
async fn a_far_address_stated_after_the_session_went_is_not_held_and_no_refusal() {
    let anchored = Anchored::new("anchored-session-gone", 8).await;
    let scene = &anchored.scene;
    let mut dialog = callflow::Call::new(&scene.alice, &scene.bob, scene.b2bua.addr)
        .offer(OFFER)
        .answer(ANSWER)
        .establish()
        .await;
    scene.h.advance(HOP).await;
    anchored.relay.release(anchored.session()).await.unwrap();
    assert_eq!(anchored.sessions().await, 0, "the relay let the call's session go");

    let mut reinvite = dialog.reinvite(Some(REOFFER)).await;
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    reinvite.expect(200).await;
    dialog.ack(None).await;
    scene.bob.receive("ACK").await;
    scene.h.advance(HOP).await;
    assert_eq!(anchored.sessions().await, 0, "a far address creates no session");
    assert_eq!(anchored.anchor.not_held(), 1, "alice's new address, answered not held");

    scene.hangup(&mut dialog).await;
    scene.h.advance(HOP).await;
    anchored.finish_with_not_held(1).await;
}
