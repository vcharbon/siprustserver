//! The canonical call's media variant through a B2BUA anchored on the relay:
//! each party's description reaches the other naming the relay's side facing
//! it, each says its own clip to that side from the answer to the BYE, and
//! the run's end judges what each heard and the media rules over the four
//! hops, the relay an element with its pairs. A relay that keeps a packet it
//! owes fails the run on the media rules (`kept_packet`).

use std::net::SocketAddr;
use std::time::Duration;

use media_harness::player::PTIME;
use media_harness::ClipName;
use media_relay_core::Side;
use rtp_trace::Fate;
use scenario_harness::{callflow, ListenerQuality};

use crate::scene::{Anchored, ALICE_VOICE, BOB_VOICE, SIDE_A, SIDE_B};

/// One clip of the reference set.
const CLIP: Duration = Duration::from_secs(2);

/// The time `detail`, a listener's figure, says it never heard.
fn never_heard(detail: &str) -> Duration {
    let (before, _) = detail.split_once(" ms never heard").unwrap_or_else(|| panic!("{detail}"));
    let figure = before.rsplit('(').next().unwrap();
    Duration::from_millis(figure.parse().unwrap_or_else(|_| panic!("{detail}")))
}

/// Bob sends from his answer, which reaches the B2BUA a hop later, as his
/// first packet reaches the relay: the relay hears bob's side only once
/// the B2BUA states his address, so it drops what it reads of him before
/// then, his first packet at most, whichever the paused instant runs first.
/// Alice never hears what it dropped, 20 ms at most, and passes; bob hears
/// all of alice, whose side the B2BUA stated from her offer.
#[tokio::test(start_paused = true)]
async fn the_media_variant_through_the_anchored_b2bua_crosses_the_relay_both_ways() {
    let anchored = Anchored::new("anchored-media-variant", 8).await;
    let scene = &anchored.scene;
    let mut dialog = anchored.call().establish().await;
    let session = anchored.relay.query(anchored.session()).await.unwrap().unwrap();
    let dropped = |side| session.side(side).unwrap().counters.dropped_not_stated;
    let (alice_side, bob_side) = (dropped(Side::A), dropped(Side::B));
    assert_eq!(alice_side, 0, "alice's side was stated from her offer");
    assert!(bob_side <= 1, "bob's first packet at most: {bob_side}");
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
    let heard: Vec<&str> = report
        .rfc_findings()
        .iter()
        .filter(|f| f.rule == "listener-heard")
        .map(|f| f.detail.as_str())
        .collect();
    assert!(heard.len() == 2, "{heard:?}");
    assert!(heard[0].starts_with("alice heard bob's clip in its call 1: "), "{heard:?}");
    assert_eq!(never_heard(heard[0]), PTIME * u32::try_from(bob_side).unwrap(), "{heard:?}");
    assert!(heard[1].starts_with("bob heard alice's clip in its call 1: 0 ms lost"), "{heard:?}");
}

/// Alice holds the call and resumes it, each a re-INVITE through the B2BUA:
/// bob falls silent at his answer to the hold and talks again at his answer
/// to the resume; alice talks throughout; the relay forwards what it owes.
/// Bob's first packet after his answer to the resume reaches the relay
/// before the resume is stated on his side, and the relay drops it, as it
/// drops his first packet of the call: alice's one silence of 20 ms is
/// what the measure accepts, nothing more.
#[tokio::test(start_paused = true)]
async fn a_hold_through_the_anchored_b2bua_silences_bob_until_the_resume() {
    let anchored = Anchored::new("anchored-media-variant-hold", 8).await;
    let scene = &anchored.scene;
    scene.h.listener_quality(ListenerQuality {
        fails_past: PTIME,
        ..ListenerQuality::SIMULATED_RELAY
    });
    let mut dialog = anchored.call().establish().await;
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

/// Alice hangs up by hand while both talk: what bob sends until the BYE
/// reaches him meets a relay that released the call's ports, as in any
/// call; the run passes, and those packets are recorded toward a released
/// bind.
#[tokio::test(start_paused = true)]
async fn a_bye_by_hand_with_media_running_through_the_anchored_b2bua_passes() {
    let anchored = Anchored::new("anchored-media-variant-bye-by-hand", 8).await;
    let scene = &anchored.scene;
    let mut dialog = anchored.call().establish().await;
    scene.h.advance(CLIP).await;
    let mut bye = dialog.bye().await;
    scene.bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    let report = anchored.finish().await;
    assert!(report.media_findings().iter().all(|f| !f.gates()), "{:?}", report.media_findings());
    let released = report.media().records().iter().filter(|r| r.fate == Fate::Released).count();
    assert!(released > 0, "bob's last packets meet the released relay");
}
