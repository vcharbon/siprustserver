//! A pair released while its last frames are in flight goes to the next
//! session. The stale frames land on the new binding from a source the next
//! session did not state: they are dropped and counted, and reach no one.
//! The next session's parties hear each other from their first frames, and
//! Bob hears only Carol's clip.

use std::time::Duration;

use media_harness::{classify, reference_clip, ClassifyOptions, ClipName};
use media_relay_core::{Release, SessionId, Side};

use crate::scene::{Scene, ALICE, BOB, CAROL, HOP, SESSION};
use media_harness::talker::FRAME_SAMPLES;

const NEXT: SessionId = SessionId(2);
const FRAMES: usize = 25;

#[tokio::test(start_paused = true)]
async fn stale_frames_on_a_reused_pair_reach_no_one_and_the_next_parties_hear_each_other() {
    let scene = Scene::with_pairs("relay-reuse-in-flight", 2);
    let alice = scene.talker("alice", ALICE).await;
    let bob = scene.talker("bob", BOB).await;
    let carol = scene.talker("carol", CAROL).await;
    let (a, _) = scene.call(SESSION).await;

    let clip = reference_clip(ClipName::Alice)[..FRAMES * FRAME_SAMPLES].to_vec();
    let alice_plays = alice.play(clip, scene.at(a.rtp), 0x0A11_CE00);
    scene.h.advance(Duration::from_millis(500)).await;
    assert_eq!(alice_plays.await.unwrap().packets, FRAMES as u64, "the last frame left at 480 ms");
    let Release::Released(first) = scene.relay.release(SESSION).await.unwrap() else {
        panic!("the first session is held until released");
    };
    let taken = first.side(Side::A).unwrap().counters.received.packets;
    let forwarded = first.side(Side::B).unwrap().counters.sent.packets;
    assert!(taken < FRAMES as u64, "frames of alice's are in flight at the release");
    let (a2, b2) = scene.call_between(NEXT, CAROL, BOB).await;
    assert_eq!(a2, a, "the full range hands the released pair out again");
    scene.h.advance(HOP * 2).await;

    let side_a = *scene.relay.query(NEXT).await.unwrap().unwrap().side(Side::A).unwrap();
    assert_eq!(side_a.counters.dropped_strict_source, FRAMES as u64 - taken, "every stale frame");
    assert_eq!(side_a.counters.received.packets, 0, "the next session took none of them");
    assert_eq!(bob.heard().packets, forwarded, "bob hears no stale frame");

    let carol_plays = carol.play(reference_clip(ClipName::Charlie), scene.at(a2.rtp), 0x0CA2_0100);
    let bob_plays = bob.play(reference_clip(ClipName::Bob), scene.at(b2.rtp), 0x0000_0B0B);
    scene.h.advance(Duration::from_millis(2000)).await;
    let carol_sent = carol_plays.await.unwrap();
    let bob_sent = bob_plays.await.unwrap();
    scene.h.advance(HOP * 2).await;

    let opts = ClassifyOptions::default();
    let carol_heard = carol.stop().await;
    assert_eq!(carol_heard.packets, bob_sent.packets, "every frame of bob's reaches carol");
    assert_eq!(classify(&carol_heard.pcm, &opts).matched, Some(ClipName::Bob));
    let bob_heard = bob.stop().await;
    assert_eq!(bob_heard.packets - forwarded, carol_sent.packets, "every frame of carol's");
    let from_carol = &bob_heard.pcm[usize::try_from(forwarded).unwrap() * FRAME_SAMPLES..];
    assert_eq!(classify(from_carol, &opts).matched, Some(ClipName::Charlie), "bob hears carol");
    assert_eq!(alice.stop().await.packets, 0, "nothing of the next session reaches alice");

    scene.relay.release(NEXT).await.unwrap();
    let report = scene.finish().await;
    assert!(report.audit.is_ok(), "layer audit: {:?}", report.audit);
}
