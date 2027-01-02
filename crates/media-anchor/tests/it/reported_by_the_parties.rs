//! What each party says in RTCP (RFC 3550 §6.4) of the media it hears, in the media
//! record of a call through the relay.

use std::sync::Arc;
use std::time::Duration;

use b2bua::anchor::{Reported, SideRecord, DEFAULT_RECORD_BOUND};
use b2bua_harness::{settle_until, B2buaSut};
use media_harness::player::PlayerConfig;
use media_harness::{reference_clip, ClipName};
use scenario_harness::callflow;

use crate::media_record::Kept;
use crate::scene::{Anchored, ALICE_MEDIA, ANSWER, BOB_MEDIA, HOP, OFFER, SIDE_A, SIDE_B};

const EACH: Duration = Duration::from_secs(1);
const BOB_EACH: Duration = Duration::from_millis(400);

/// Alice and bob talk at once, a [`HOP`] away from the relay each way, and each reports
/// what it heard at an interval of its own.
#[tokio::test(start_paused = true)]
async fn the_record_tells_what_each_party_reported_of_the_other_s_media() {
    let sink = Arc::new(Kept::default());
    let to_sink = sink.clone();
    let route = move |bob_port| {
        B2buaSut::route_all_to("127.0.0.1", bob_port).relay_records(to_sink, DEFAULT_RECORD_BOUND)
    };
    let anchored = Anchored::with("media-record-reported", 8, route).await;
    let scene = &anchored.scene;
    let reporting =
        |at: &str, each| PlayerConfig::for_address(at.parse().unwrap()).with_reports(each, "party");
    let of_alice = reporting(ALICE_MEDIA, EACH);
    let alice = anchored.player_with_rtcp("alice-media", ALICE_MEDIA, of_alice).await;
    let of_bob = reporting(BOB_MEDIA, BOB_EACH);
    let bob = anchored.player_with_rtcp("bob-media", BOB_MEDIA, of_bob).await;
    let mut dialog = callflow::Call::new(&scene.alice, &scene.bob, scene.b2bua.addr)
        .offer(OFFER)
        .answer(ANSWER)
        .establish()
        .await;
    scene.h.advance(HOP).await;
    let alice_plays = alice.say(reference_clip(ClipName::Alice), anchored.at(SIDE_A));
    let bob_plays = bob.say(reference_clip(ClipName::Bob), anchored.at(SIDE_B));
    scene.h.advance(EACH * 4).await;
    alice_plays.await.unwrap();
    bob_plays.await.unwrap();
    alice.stop().await;
    bob.stop().await;
    scene.h.advance(HOP).await;
    scene.hangup(&mut dialog).await;
    scene.h.advance(HOP).await;
    settle_until(|| !sink.records().is_empty()).await;

    let records = sink.records();
    let [record] = records.as_slice() else { panic!("one record: {records:#?}") };
    let said = |side: &Option<SideRecord>| {
        side.as_ref().unwrap().report.statistics.as_ref().unwrap().reported
    };
    let told = |samples| {
        Some(Reported { loss_percent: 0, jitter_ms: Some(0), round_trip_ms: Some(200), samples })
    };
    assert_eq!((said(&record.caller), said(&record.callee)), (told(3), told(6)));
    anchored.finish().await;
}
