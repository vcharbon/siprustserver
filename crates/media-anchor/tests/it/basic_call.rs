//! One basic call through a real B2BUA anchored on the relay: each party
//! receives a description naming the relay's side facing it, the relay hears
//! and sends to each party at the address its own description stated, the
//! audio crosses both ways through the relay, and the call's end releases
//! the session.
//!
//! The handshake is driven by hand: the relayed descriptions are the
//! subject (`scenario_harness::callflow`).

use std::time::Duration;

use media_harness::{classify, reference_clip, ClassifyOptions, ClipName};
use media_relay_core::{Flow, SessionId, Side};

use crate::scene::{Anchored, ALICE_MEDIA, ANSWER, BOB_MEDIA, FIRST_PORT, HOP, OFFER};

/// The session the relay allocates first, and its two sides' RTP ports.
const SESSION: SessionId = SessionId(1);
const SIDE_A: u16 = FIRST_PORT;
const SIDE_B: u16 = FIRST_PORT + 2;
/// Alice's offer as bob receives it: received at side B.
const OFFERED_TO_BOB: &str = "v=0\r\no=alice 2890844526 2890844526 IN IP4 192.0.2.10\r\ns=-\r\n\
                              c=IN IP4 203.0.113.1\r\nt=0 0\r\nm=audio 30002 RTP/AVP 0\r\n";
/// Bob's answer as alice receives it: received at side A.
const ANSWERED_TO_ALICE: &str = "v=0\r\no=bob 2808844564 2808844564 IN IP4 198.51.100.20\r\n\
                                 s=-\r\nc=IN IP4 203.0.113.1\r\nt=0 0\r\nm=audio 30000 RTP/AVP 0\r\n";

#[tokio::test(start_paused = true)]
async fn a_basic_call_is_anchored_on_the_relay_both_ways_and_released_at_its_end() {
    let anchored = Anchored::new("anchored-basic-call", 8).await;
    let scene = &anchored.scene;
    let mut call =
        scene.alice.invite(&scene.bob).with_sdp(OFFER).through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    let offered = String::from_utf8(uas.request().body().to_vec()).unwrap();
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    let answered = String::from_utf8(call.expect(200).await.body().to_vec()).unwrap();
    let mut dialog = call.ack().await;
    scene.bob.receive("ACK").await;

    assert_eq!(offered, OFFERED_TO_BOB, "bob is offered side B");
    assert_eq!(answered, ANSWERED_TO_ALICE, "alice is answered side A");
    let report = anchored.relay.query(SESSION).await.unwrap().expect("the call holds a session");
    let stated = |side| report.side(side).and_then(|s| s.stated).map(|far| far.rtp);
    assert_eq!(stated(Side::A), Some(ALICE_MEDIA.parse().unwrap()), "side A hears alice");
    assert_eq!(stated(Side::B), Some(BOB_MEDIA.parse().unwrap()), "side B hears bob");

    let alice = anchored.talker("alice-media", ALICE_MEDIA).await;
    let bob = anchored.talker("bob-media", BOB_MEDIA).await;
    let alice_plays = alice.play(reference_clip(ClipName::Alice), anchored.at(SIDE_A), 0x0A11_CE00);
    let bob_plays = bob.play(reference_clip(ClipName::Bob), anchored.at(SIDE_B), 0x0000_0B0B);
    scene.h.advance(Duration::from_secs(2)).await;
    let alice_sent = alice_plays.await.unwrap();
    let bob_sent = bob_plays.await.unwrap();
    scene.h.advance(HOP * 2).await;
    let alice_heard = alice.stop().await;
    let bob_heard = bob.stop().await;

    let opts = ClassifyOptions::default();
    assert_eq!(classify(&alice_heard.pcm, &opts).matched, Some(ClipName::Bob), "alice hears bob");
    assert_eq!(classify(&bob_heard.pcm, &opts).matched, Some(ClipName::Alice), "bob hears alice");
    assert_eq!(alice_heard.sources, vec![anchored.at(SIDE_A)], "alice hears only the relay");
    assert_eq!(bob_heard.sources, vec![anchored.at(SIDE_B)], "bob hears only the relay");
    let report = anchored.relay.query(SESSION).await.unwrap().expect("held until the BYE");
    let side_a = report.side(Side::A).unwrap().counters;
    let side_b = report.side(Side::B).unwrap().counters;
    let from_alice = Flow { packets: alice_sent.packets, bytes: alice_sent.bytes };
    let from_bob = Flow { packets: bob_sent.packets, bytes: bob_sent.bytes };
    assert_eq!((side_a.received, side_b.sent), (from_alice, from_alice));
    assert_eq!((side_b.received, side_a.sent), (from_bob, from_bob));

    scene.hangup(&mut dialog).await;
    scene.h.advance(HOP).await;
    assert_eq!(anchored.relay.query(SESSION).await.unwrap(), None, "the BYE released it");
    assert_eq!(anchored.sessions().await, 0);
    anchored.finish().await;
}
