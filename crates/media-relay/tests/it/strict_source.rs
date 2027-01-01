//! A third party that sends to the port of a side stated as Alice's is
//! dropped and counted; Bob hears Alice alone.

use std::time::Duration;

use media_harness::{classify, reference_clip, ClassifyOptions, ClipName};
use media_relay_core::Side;
use rtp_wire::{PayloadType, RtpHeader, Seq, Ssrc, Timestamp};
use scenario_harness::WaiverScope;

use crate::keyring::{on_both, Media};
use crate::scene::{Scene, ALICE, BOB, HOP, MALLORY, SESSION};
use media_harness::player::{Codec, FRAME_SAMPLES, PTIME};

on_both!(a_third_party_sending_to_a_sides_port_is_dropped_and_counted);

const INTRUSIONS: u64 = 25;

/// One PCMU frame of the Charlie clip, as an RTP packet of its own stream.
fn intrusion() -> Vec<u8> {
    let header = RtpHeader {
        marker: false,
        payload_type: PayloadType::new(0).unwrap(),
        seq: Seq::new(1),
        timestamp: Timestamp::new(160),
        ssrc: Ssrc::new(0x0BAD),
        csrcs: &[],
        extension: None,
        padding: 0,
    };
    let payload = Codec::Pcmu.encode(&reference_clip(ClipName::Charlie)[..FRAME_SAMPLES]);
    let mut packet = vec![0; 12 + payload.len()];
    header.write(&payload, &mut packet).unwrap();
    packet
}

async fn a_third_party_sending_to_a_sides_port_is_dropped_and_counted(media: Media) {
    let scene = Scene::of(media, "relay-strict-source");
    scene.h.waive(
        WaiverScope::rule("media-sequence", "the intruder sends one packet again and again")
            .on_party("mallory"),
    );
    let alice = scene.player("alice", ALICE).await;
    let bob = scene.player("bob", BOB).await;
    let mallory = scene.player("mallory", MALLORY).await;
    let (a, _) = scene.call(SESSION).await;

    let alice_plays = alice.say(reference_clip(ClipName::Alice), scene.at(a.rtp));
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
