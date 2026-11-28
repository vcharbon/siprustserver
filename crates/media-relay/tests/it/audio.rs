//! Two parties exchange a reference clip each way through the relay; each
//! hears the other's clip, judged by `media-harness`'s classifier, and the
//! relay's counters match what was sent.

use std::time::Duration;

use media_harness::{classify, reference_clip, ClassifyOptions, ClipName};
use media_relay_core::{Flow, Release, Side};

use crate::scene::{Scene, ALICE, BOB, HOP, SESSION};

#[tokio::test(start_paused = true)]
async fn alice_and_bob_hear_each_others_clip_through_the_relay() {
    let scene = Scene::new("relay-two-way-audio");
    let alice = scene.talker("alice", ALICE).await;
    let bob = scene.talker("bob", BOB).await;
    let (a, b) = scene.call(SESSION).await;

    let alice_plays = alice.play(reference_clip(ClipName::Alice), scene.at(a.rtp), 0x0A11_CE00);
    let bob_plays = bob.play(reference_clip(ClipName::Bob), scene.at(b.rtp), 0x0000_0B0B);
    scene.h.advance(Duration::from_secs(2)).await;
    let alice_sent = alice_plays.await.unwrap();
    let bob_sent = bob_plays.await.unwrap();
    scene.h.advance(HOP * 2).await;

    let alice_heard = alice.stop().await;
    let bob_heard = bob.stop().await;
    let opts = ClassifyOptions::default();
    assert_eq!(classify(&alice_heard.pcm, &opts).matched, Some(ClipName::Bob), "alice hears bob");
    assert_eq!(classify(&bob_heard.pcm, &opts).matched, Some(ClipName::Alice), "bob hears alice");
    assert_eq!(alice_heard.sources, vec![scene.at(a.rtp)], "alice hears from her side's port");
    assert_eq!(bob_heard.sources, vec![scene.at(b.rtp)], "bob hears from his side's port");
    assert_eq!(alice_sent.packets, 100, "a 2 s clip is 100 frames of 20 ms");
    assert_eq!((bob_heard.packets, bob_heard.bytes), (alice_sent.packets, alice_sent.bytes));
    assert_eq!((alice_heard.packets, alice_heard.bytes), (bob_sent.packets, bob_sent.bytes));

    let Release::Released(report) = scene.relay.release(SESSION).await.unwrap() else {
        panic!("the session is held until released");
    };
    let side_a = report.side(Side::A).unwrap().counters;
    let side_b = report.side(Side::B).unwrap().counters;
    let from_alice = Flow { packets: alice_sent.packets, bytes: alice_sent.bytes };
    let from_bob = Flow { packets: bob_sent.packets, bytes: bob_sent.bytes };
    assert_eq!((side_a.received, side_b.sent), (from_alice, from_alice));
    assert_eq!((side_b.received, side_a.sent), (from_bob, from_bob));

    let report = scene.finish().await;
    assert!(report.audit.is_ok(), "layer audit: {:?}", report.audit);
}
