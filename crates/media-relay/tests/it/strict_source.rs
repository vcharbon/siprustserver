//! A third party that sends to the port of a side stated as Alice's is
//! dropped and counted; Bob hears Alice alone.

use std::time::Duration;

use media::codec::mulaw_encode;
use media::rtp::{encode_rtp, RtpHeader};
use media_harness::{classify, reference_clip, ClassifyOptions, ClipName};
use media_relay_core::Side;

use crate::scene::{Scene, ALICE, BOB, HOP, MALLORY, SESSION};
use media_harness::talker::{FRAME_SAMPLES, PTIME};

const INTRUSIONS: u64 = 25;

/// One PCMU frame of the Charlie clip, as an RTP packet of its own stream.
fn intrusion() -> Vec<u8> {
    let header = RtpHeader {
        version: 2,
        padding: false,
        extension: false,
        marker: false,
        payload_type: 0,
        sequence_number: 1,
        timestamp: 160,
        ssrc: 0x0BAD,
    };
    let frame = &reference_clip(ClipName::Charlie)[..FRAME_SAMPLES];
    encode_rtp(&header, &mulaw_encode(frame))
}

#[tokio::test(start_paused = true)]
async fn a_third_party_sending_to_a_sides_port_is_dropped_and_counted() {
    let scene = Scene::new("relay-strict-source");
    let alice = scene.talker("alice", ALICE).await;
    let bob = scene.talker("bob", BOB).await;
    let mallory = scene.talker("mallory", MALLORY).await;
    let (a, _) = scene.call(SESSION).await;

    let alice_plays = alice.play(reference_clip(ClipName::Alice), scene.at(a.rtp), 0x0A11_CE00);
    scene.h.advance(Duration::from_millis(500)).await;
    let intrusion = intrusion();
    for _ in 0..INTRUSIONS {
        mallory.send(&intrusion, scene.at(a.rtp)).await;
        scene.h.advance(PTIME).await;
    }
    scene.h.advance(Duration::from_millis(1000)).await;
    let alice_sent = alice_plays.await.unwrap();
    scene.h.advance(HOP * 2).await;

    let report = scene.relay.query(SESSION).await.unwrap().unwrap();
    let side_a = report.side(Side::A).unwrap();
    assert_eq!(side_a.counters.dropped_strict_source, INTRUSIONS);
    assert_eq!(side_a.counters.received.packets, alice_sent.packets);

    let bob_heard = bob.stop().await;
    assert_eq!(bob_heard.packets, alice_sent.packets, "no intruding packet reaches bob");
    let verdict = classify(&bob_heard.pcm, &ClassifyOptions::default());
    assert_eq!(verdict.matched, Some(ClipName::Alice), "bob hears alice, not the intruder");

    alice.stop().await;
    mallory.stop().await;
    scene.relay.release(SESSION).await.unwrap();
    let report = scene.finish().await;
    assert!(report.audit.is_ok(), "layer audit: {:?}", report.audit);
}
