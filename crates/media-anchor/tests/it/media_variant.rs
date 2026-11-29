//! The canonical call's media variant through a B2BUA anchored on the relay:
//! each party's description reaches the other naming the relay's side facing
//! it, each says its own clip to that side from the answer to the BYE, and
//! the run's end judges what each heard and the media rules over the four
//! hops, the relay an element with its pairs. A relay that keeps a packet it
//! owes fails the run on the media rules.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use b2bua_harness::B2buaSut;
use media_harness::ClipName;
use scenario_harness::callflow::{self, Call};
use scenario_harness::expect_failure;

use crate::kept_packet::keeping_one_toward;
use crate::scene::{Anchored, SIDE_A, SIDE_B};

/// Where alice's media binds: the run's first voice.
const ALICE_VOICE: &str = "127.0.0.1:16384";
/// Where bob's media binds: the run's second voice.
const BOB_VOICE: &str = "127.0.0.1:16386";
/// One clip of the reference set.
const CLIP: Duration = Duration::from_secs(2);

#[tokio::test(start_paused = true)]
async fn the_media_variant_through_the_anchored_b2bua_crosses_the_relay_both_ways() {
    let anchored = Anchored::new("anchored-media-variant", 8).await;
    let scene = &anchored.scene;
    let mut dialog =
        Call::new(&scene.alice, &scene.bob, scene.b2bua.addr).with_media().establish().await;
    scene.hangup(&mut dialog).await;
    let (alice, bob) = (scene.alice.media().heard(), scene.bob.media().heard());
    assert_eq!(alice.sources, vec![anchored.at(SIDE_A)], "alice hears only the relay");
    assert_eq!(bob.sources, vec![anchored.at(SIDE_B)], "bob hears only the relay");
    let alice_in = (ALICE_VOICE.parse().unwrap(), anchored.at(SIDE_A));
    let bob_in = (BOB_VOICE.parse().unwrap(), anchored.at(SIDE_B));
    let report = anchored.finish().await;
    let hops: Vec<(SocketAddr, SocketAddr)> =
        report.media_forwarding().iter().map(|(hop, _)| *hop).collect();
    assert_eq!(hops, [alice_in, bob_in], "each party's stream enters the relay at its side");
    assert!(report.media_findings().iter().all(|f| !f.gates()), "{:?}", report.media_findings());
}

/// Alice holds the call and resumes it, each a re-INVITE through the B2BUA:
/// bob falls silent at his answer to the hold and talks again at his answer
/// to the resume; alice talks throughout; the relay forwards what it owes.
#[tokio::test(start_paused = true)]
async fn a_hold_through_the_anchored_b2bua_silences_bob_until_the_resume() {
    let anchored = Anchored::new("anchored-media-variant-hold", 8).await;
    let scene = &anchored.scene;
    let mut dialog =
        Call::new(&scene.alice, &scene.bob, scene.b2bua.addr).with_media().establish().await;
    scene.h.advance(CLIP).await;
    scene.alice.media().expect_heard(ClipName::Bob);
    callflow::hold(&mut dialog, &scene.bob).await;
    scene.h.advance(CLIP).await;
    scene.alice.media().expect_silence();
    scene.bob.media().expect_heard(ClipName::Alice);
    callflow::resume(&mut dialog, &scene.bob).await;
    scene.h.advance(CLIP).await;
    scene.alice.media().expect_heard(ClipName::Bob);
    scene.bob.media().expect_heard(ClipName::Alice);
    scene.hangup(&mut dialog).await;
    let report = anchored.finish().await;
    assert!(report.media_findings().iter().all(|f| !f.gates()), "{:?}", report.media_findings());
}

#[tokio::test(start_paused = true)]
async fn the_media_variant_on_a_relay_that_keeps_an_owed_packet_fails_on_the_media_rules() {
    let failed = expect_failure(async {
        let anchored = Anchored::on_network(
            "anchored-media-variant-kept",
            8,
            keeping_one_toward(BOB_VOICE.parse().unwrap()),
            |anchor| Arc::new(anchor),
            |bob_port| B2buaSut::route_all_to("127.0.0.1", bob_port),
        )
        .await;
        let scene = &anchored.scene;
        let mut dialog =
            Call::new(&scene.alice, &scene.bob, scene.b2bua.addr).with_media().establish().await;
        assert_eq!(scene.bob.media().addr(), BOB_VOICE.parse().unwrap());
        scene.hangup(&mut dialog).await;
        anchored.finish().await;
    })
    .await;
    let head = "red because media rule media-pass-through fired (charged to relay)";
    assert!(failed.digest().starts_with(head), "{}", failed.panic);
}
