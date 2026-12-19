//! An anchored call whose first destination refuses it and whose decision
//! fails it over to a second: the leg the failover dials is offered the
//! relay's callee side as the first one was, the relay hears the second
//! destination at the address its answer states, and the audio crosses to
//! it. The failure consult the decision service reads carries no anchor.

use std::sync::{Arc, Mutex};

use b2bua::anchor::ANCHOR_EXT;
use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{CallTreatment, NewCallResponse, ScriptedDecisionEngine};
use b2bua_harness::B2buaSut;
use media_harness::ClipName;
use media_relay_core::Side;

use crate::scene::{Anchored, ALICE_MEDIA, OFFER};

/// The port carol, the failover destination, listens on.
const CAROL_PORT: u16 = 5071;
const CAROL_MEDIA: &str = "198.51.100.30:5006";
/// Carol's answer: the stream received at [`CAROL_MEDIA`].
const CAROL_ANSWER: &str = "v=0\r\no=carol 3108844564 3108844564 IN IP4 198.51.100.30\r\n\
                            s=-\r\nc=IN IP4 198.51.100.30\r\nt=0 0\r\nm=audio 5006 RTP/AVP 0\r\n";
/// Alice's offer as each destination receives it: received at side B.
const OFFERED: &str = "v=0\r\no=alice 2890844526 2890844526 IN IP4 192.0.2.10\r\ns=-\r\n\
                       c=IN IP4 203.0.113.1\r\nt=0 0\r\nm=audio 30002 RTP/AVP 0\r\n";

#[tokio::test(start_paused = true)]
async fn a_failover_leg_is_anchored_on_the_callee_side_and_hears_the_caller() {
    let consults: Arc<Mutex<Vec<Vec<String>>>> = Arc::default();
    let seen = consults.clone();
    let anchored = Anchored::with("anchored-failover", 8, move |bob_port| {
        let decision = ScriptedDecisionEngine::builder()
            .fallback(move |_| {
                let mut first = route_to("127.0.0.1", bob_port);
                first.callback_context = Some("ctx".into());
                NewCallResponse::Route(first)
            })
            .on_failure(move |req| {
                seen.lock().unwrap().push(req.snapshot.service_ext.keys().cloned().collect());
                CallTreatment::Route(route_to("127.0.0.1", CAROL_PORT))
            })
            .build();
        B2buaSut::builder(Arc::new(decision))
    })
    .await;
    let scene = &anchored.scene;
    let carol = scene.h.agent("carol", &format!("127.0.0.1:{CAROL_PORT}")).await;
    let mut call =
        scene.alice.invite(&scene.bob).with_sdp(OFFER).through(scene.b2bua.addr).send().await;
    let mut first = scene.bob.receive("INVITE").await;
    let offered_to_bob = String::from_utf8(first.request().body().to_vec()).unwrap();
    first.respond(486, "Busy Here").await;
    scene.bob.receive("ACK").await;

    let mut second = carol.receive("INVITE").await;
    let offered_to_carol = String::from_utf8(second.request().body().to_vec()).unwrap();
    second.respond(200, "OK").with_sdp(CAROL_ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    carol.receive("ACK").await;
    assert_eq!(offered_to_bob, OFFERED, "the first destination is offered side B");
    assert_eq!(offered_to_carol, OFFERED, "so is the failover's");
    assert_eq!(anchored.stated(Side::B).await, Some(CAROL_MEDIA.parse().unwrap()));
    let consulted = consults.lock().unwrap().clone();
    assert_eq!(consulted.len(), 1, "one failure consult");
    assert!(!consulted.concat().iter().any(|k| k == ANCHOR_EXT), "no anchor in {consulted:?}");

    let alice = anchored.player("alice-media", ALICE_MEDIA).await;
    let carol_media = anchored.player("carol-media", CAROL_MEDIA).await;
    let heard = anchored.exchange(&alice, &carol_media).await;
    assert_eq!(heard, (Some(ClipName::Bob), Some(ClipName::Alice)), "the audio crosses to carol");
    alice.stop().await;
    carol_media.stop().await;

    let mut bye = dialog.bye().await;
    carol.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    anchored.finish().await;
}
