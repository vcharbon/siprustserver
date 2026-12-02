//! A hold on an anchored call whose held party does not comply: alice
//! re-offers `sendonly`, bob answers `recvonly` and goes on sending, against
//! his own answer (RFC 3264 §6.1). The relay sends a party nothing its stated
//! direction does not receive, so alice hears none of bob until her resume,
//! while bob hears alice throughout.

use media_harness::ClipName;
use scenario_harness::{callflow, Dialog, WaiverScope};

use crate::scene::{Anchored, ALICE_MEDIA, ANSWER, BOB_MEDIA, HOP, OFFER};

/// Alice's re-offer holding the call: her session's next version, sending
/// only, at her own address.
const HOLD: &str = "v=0\r\no=alice 2890844526 2890844527 IN IP4 192.0.2.10\r\ns=-\r\n\
                    c=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 49170 RTP/AVP 0\r\na=sendonly\r\n";
/// Bob's answer to [`HOLD`]: receiving only.
const HELD: &str = "v=0\r\no=bob 2808844564 2808844565 IN IP4 198.51.100.20\r\ns=-\r\n\
                    c=IN IP4 198.51.100.20\r\nt=0 0\r\nm=audio 5004 RTP/AVP 0\r\na=recvonly\r\n";
/// Alice's re-offer resuming the call.
const RESUME: &str = "v=0\r\no=alice 2890844526 2890844528 IN IP4 192.0.2.10\r\ns=-\r\n\
                      c=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 49170 RTP/AVP 0\r\na=sendrecv\r\n";
/// Bob's answer to [`RESUME`]: sending and receiving.
const RESUMED: &str = "v=0\r\no=bob 2808844564 2808844566 IN IP4 198.51.100.20\r\ns=-\r\n\
                       c=IN IP4 198.51.100.20\r\nt=0 0\r\nm=audio 5004 RTP/AVP 0\r\n";

/// Each party heard the other.
const BOTH_WAYS: (Option<ClipName>, Option<ClipName>) =
    (Some(ClipName::Bob), Some(ClipName::Alice));

#[tokio::test(start_paused = true)]
async fn a_held_party_sending_against_its_recvonly_answer_is_not_heard_by_the_holder() {
    let anchored = Anchored::new("anchored-held-party-sends", 8).await;
    let scene = &anchored.scene;
    scene.h.waive(
        WaiverScope::rule("media-direction", "bob sends against his recvonly answer")
            .on_party("bob-media"),
    );
    let mut dialog = callflow::Call::new(&scene.alice, &scene.bob, scene.b2bua.addr)
        .offer(OFFER)
        .answer(ANSWER)
        .establish()
        .await;
    let alice = anchored.player("alice-media", ALICE_MEDIA).await;
    let bob = anchored.player("bob-media", BOB_MEDIA).await;
    assert_eq!(anchored.exchange(&alice, &bob).await, BOTH_WAYS, "before the hold");

    reoffer(&anchored, &mut dialog, HOLD, HELD).await;
    let held = anchored.exchange(&alice, &bob).await;
    assert_eq!(held, (None, Some(ClipName::Alice)), "the holder hears nothing of bob");

    reoffer(&anchored, &mut dialog, RESUME, RESUMED).await;
    assert_eq!(anchored.exchange(&alice, &bob).await, BOTH_WAYS, "once resumed");

    alice.stop().await;
    bob.stop().await;
    scene.hangup(&mut dialog).await;
    anchored.finish().await;
}

/// Alice's re-INVITE offering `offer`, bob's 200 answering `answer`, and the
/// ACK, each across the B2BUA.
async fn reoffer(anchored: &Anchored, dialog: &mut Dialog, offer: &str, answer: &str) {
    let scene = &anchored.scene;
    let mut reinvite = dialog.reinvite(Some(offer)).await;
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(answer).await;
    reinvite.expect(200).await;
    dialog.ack(None).await;
    scene.bob.receive("ACK").await;
    scene.h.advance(HOP).await;
}
