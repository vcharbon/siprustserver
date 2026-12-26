//! The answer the stack gives the caller in place of a callee's bodiless 2xx
//! on an anchored call: the stack acknowledged his reliable 183 itself, the
//! caller having offered no `100rel` (RFC 3262 §3), so her 2xx carries his
//! answer (RFC 3261 §13.2.1). It reaches her as a 2xx of his would, on the
//! relay side facing her and never at his own address, and settles the
//! exchange.

use b2bua_harness::B2buaSut;
use media_relay_core::Side;

use crate::framed::on_the_relay;
use crate::reoffer::{offering_100rel_toward_bob, ALICE_MOVED, REOFFER};
use crate::scene::{Anchored, ALICE_MEDIA, ANSWER, BOB_MEDIA, HOP, OFFER, SIDE_A};

/// Bob's address once he answered [`REOFFER`].
const BOB_MOVED: &str = "198.51.100.20:5008";
/// Bob's answer to [`REOFFER`]: his session's next version, received at
/// [`BOB_MOVED`].
const REANSWER: &str = "v=0\r\no=bob 2808844564 2808844565 IN IP4 198.51.100.20\r\ns=-\r\n\
                        c=IN IP4 198.51.100.20\r\nt=0 0\r\nm=audio 5008 RTP/AVP 0\r\n";

#[tokio::test(start_paused = true)]
async fn the_answer_given_in_a_bodiless_200_is_on_the_relay() {
    let anchored = Anchored::with("anchored-reliable-answer", 8, |bob_port| {
        B2buaSut::builder(offering_100rel_toward_bob(bob_port))
    })
    .await;
    let scene = &anchored.scene;
    let invite = scene.alice.invite(&scene.bob).with_sdp(OFFER);
    let mut call = invite.through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(183, "Session Progress").reliable(1).with_sdp(ANSWER).await;
    scene.bob.receive("PRACK").await.respond(200, "OK").await;
    call.expect(183).await;
    uas.respond(200, "OK").await;
    let ok = call.expect(200).await;
    let given = String::from_utf8_lossy(ok.body()).into_owned();
    assert_eq!(given, on_the_relay(ANSWER, SIDE_A), "bob's answer, on the relay");
    let mut dialog = call.ack().await;
    scene.bob.receive("ACK").await;
    scene.h.advance(HOP).await;
    assert_eq!(anchored.stated(Side::A).await, Some(ALICE_MEDIA.parse().unwrap()));
    assert_eq!(anchored.stated(Side::B).await, Some(BOB_MEDIA.parse().unwrap()));

    let mut reinvite = dialog.reinvite(Some(REOFFER)).await;
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(183, "Session Progress").reliable(2).with_sdp(REANSWER).await;
    scene.bob.receive("PRACK").await.respond(200, "OK").await;
    reinvite.expect(183).await;
    scene.h.advance(HOP).await;
    assert_eq!(anchored.stated(Side::A).await, Some(ALICE_MEDIA.parse().unwrap()), "previewed");
    uas.respond(200, "OK").await;
    let ok = reinvite.expect(200).await;
    let given = String::from_utf8_lossy(ok.body()).into_owned();
    assert_eq!(given, on_the_relay(REANSWER, SIDE_A), "bob's second answer, on the relay");
    dialog.ack(None).await;
    scene.bob.receive("ACK").await;
    scene.h.advance(HOP).await;
    assert_eq!(anchored.stated(Side::A).await, Some(ALICE_MOVED.parse().unwrap()), "answered");
    assert_eq!(anchored.stated(Side::B).await, Some(BOB_MOVED.parse().unwrap()), "answered");

    scene.hangup(&mut dialog).await;
    anchored.finish().await;
}
