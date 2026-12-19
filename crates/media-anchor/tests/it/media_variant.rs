//! The canonical call's media variant through a B2BUA anchored on the relay:
//! each party's description reaches the other naming the relay's side facing
//! it, each says its own clip to that side from the answer to the BYE, and
//! the run's end judges what each heard and the media rules over the four
//! hops, the relay an element with its pairs. A relay that keeps a packet it
//! owes fails the run on the media rules (`kept_packet`).

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use b2bua_harness::B2buaSut;
use media_harness::player::PTIME;
use media_harness::ClipName;
use media_relay_core::Side;
use rtp_trace::Fate;
use scenario_harness::{callflow, expect_failure, ListenerQuality, RunReport, WaiverScope};

use crate::scene::{Anchored, ALICE_VOICE, BOB_VOICE, SIDE_A, SIDE_B};
use scenario_harness::faulty_relay::{faulty, Fault};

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

/// Alice's listener judgement in the hold test: the suite's, but for one
/// silence of one packet at most, bob's first packet after his answer to
/// the resume, which reaches the relay before the resume is stated on his
/// side. Bob's listener judgement and the media measure stay the suite's.
const HOLD: ListenerQuality = ListenerQuality { fails_past: PTIME, ..SIMULATED_RELAY };

/// The suite's listener judgement.
const SIMULATED_RELAY: ListenerQuality = ListenerQuality::SIMULATED_RELAY;

/// Alice holds the call and resumes it, each a re-INVITE through the B2BUA,
/// on `anchored`, alice's listener judgement [`HOLD`]; `resuming` is set
/// as the resume starts. The run's report.
async fn held_and_resumed(anchored: Anchored, resuming: &AtomicBool) -> RunReport {
    let scene = &anchored.scene;
    scene.h.listener_quality_of(&scene.alice, HOLD);
    let mut dialog = anchored.call().establish().await;
    scene.h.advance(CLIP).await;
    scene.alice.media().expect_heard(ClipName::Bob);
    callflow::hold(&mut dialog, &scene.bob).await;
    scene.h.advance(CLIP).await;
    scene.alice.media().expect_silence();
    scene.bob.media().expect_heard(ClipName::Alice);
    resuming.store(true, Ordering::SeqCst);
    callflow::resume(&mut dialog, &scene.bob).await;
    scene.h.advance(CLIP).await;
    scene.alice.media().expect_heard(ClipName::Bob);
    scene.bob.media().expect_heard(ClipName::Alice);
    scene.hangup(&mut dialog).await;
    anchored.finish().await
}

/// Alice holds the call and resumes it: bob falls silent at his answer to
/// the hold and talks again at his answer to the resume; alice talks
/// throughout; the relay forwards what it owes. The relay drops bob's
/// first packet after his answer to the resume, as it drops his first
/// packet of the call: alice's one silence of 20 ms is what [`HOLD`]
/// accepts, and the media measure counts nothing owed kept.
#[tokio::test(start_paused = true)]
async fn a_hold_through_the_anchored_b2bua_silences_bob_until_the_resume() {
    let anchored = Anchored::new("anchored-media-variant-hold", 8).await;
    let report = held_and_resumed(anchored, &AtomicBool::new(false)).await;
    assert!(report.media_findings().iter().all(|f| !f.gates()), "{:?}", report.media_findings());
    let measured = report.rfc_findings().iter().filter(|f| f.rule == "media-pass-through");
    assert_eq!(measured.count(), 0, "the measure counts nothing owed kept");
}

/// Every datagram the relay's ports send passes but the `nth` toward `to`,
/// counted from one, once `armed` is set.
struct KeepsNth {
    to: SocketAddr,
    nth: usize,
    armed: Arc<AtomicBool>,
    sent: AtomicUsize,
}

impl Fault for KeepsNth {
    fn send(&self, dst: SocketAddr) -> Option<SocketAddr> {
        let counted = dst == self.to && self.armed.load(Ordering::SeqCst);
        let n = self.sent.fetch_add(usize::from(counted), Ordering::SeqCst);
        let kept = counted && n.saturating_add(1) == self.nth;
        (!kept).then_some(dst)
    }
}

/// The anchored call named `name` on a relay keeping the `nth` datagram it
/// sends toward `to` once `armed` is set.
async fn keeping(name: &str, to: &str, nth: usize, armed: Arc<AtomicBool>) -> Anchored {
    let to = to.parse().unwrap();
    let fault: Arc<dyn Fault> = Arc::new(KeepsNth { to, nth, armed, sent: AtomicUsize::new(0) });
    Anchored::on_network(
        name,
        8,
        move |recorded| faulty(recorded, fault.clone()),
        |anchor| Arc::new(anchor),
        |bob_port| B2buaSut::route_all_to("127.0.0.1", bob_port),
    )
    .await
}

/// The canonical variant on a relay keeping alice's first packet it owes
/// bob, sent once both sides are stated: the measure accepts no packet
/// owed kept, and fails the run, though the listener judgement passes the
/// 20 ms bob missed at his start.
#[tokio::test(start_paused = true)]
async fn the_variant_fails_on_a_relay_keeping_the_callers_first_owed_packet() {
    let failed = expect_failure(async {
        let armed = Arc::new(AtomicBool::new(true));
        let anchored = keeping("anchored-media-variant-callers-first", BOB_VOICE, 1, armed).await;
        let scene = &anchored.scene;
        let mut dialog = anchored.call().establish().await;
        scene.h.advance(CLIP).await;
        scene.hangup(&mut dialog).await;
        anchored.finish().await;
    })
    .await;
    let head =
        "red because the media measure failed: media-pass-through measured (charged to relay)";
    assert!(failed.digest().starts_with(head), "{}", failed.panic);
    assert!(failed.panic.contains("cut-at-start: "), "{}", failed.panic);
}

/// The suite's quality, [`Anchored`]'s own, on a relay keeping alice's
/// 50th packet it owes bob in the canonical variant: the measure accepts no
/// packet owed kept, and fails the run.
#[tokio::test(start_paused = true)]
async fn the_suites_quality_fails_a_relay_keeping_one_packet_in_the_middle() {
    let failed = expect_failure(async {
        let armed = Arc::new(AtomicBool::new(true));
        let anchored = keeping("anchored-media-variant-one-kept", BOB_VOICE, 50, armed).await;
        let scene = &anchored.scene;
        let mut dialog = anchored.call().establish().await;
        scene.h.advance(CLIP).await;
        scene.hangup(&mut dialog).await;
        anchored.finish().await;
    })
    .await;
    let head =
        "red because the media measure failed: media-pass-through measured (charged to relay)";
    assert!(failed.digest().starts_with(head), "{}", failed.panic);
    assert!(failed.panic.contains("lost-in-middle: "), "{}", failed.panic);
}

/// The canonical variant on a relay keeping bob's first packet it
/// forwards to alice, beside the one it drops before his side is stated,
/// the measure at the product's quality: alice misses 40 ms at her start,
/// one frame past what the suite's listener judgement accepts.
#[tokio::test(start_paused = true)]
async fn the_suites_listener_fails_one_frame_past_the_callees_first_packet() {
    let failed = expect_failure(async {
        let armed = Arc::new(AtomicBool::new(true));
        let anchored = keeping("anchored-media-variant-callees-first", ALICE_VOICE, 1, armed).await;
        let scene = &anchored.scene;
        scene.h.measure_quality(ListenerQuality::DEFAULT);
        let mut dialog = anchored.call().establish().await;
        scene.h.advance(CLIP).await;
        scene.hangup(&mut dialog).await;
        anchored.finish().await;
    })
    .await;
    let alice = failed.panic.find("alice heard bob's clip in its call 1: ");
    let alice = alice.and_then(|at| failed.panic.get(at..)).unwrap_or_default();
    assert!(alice.contains("cut at the start past the 20 ms start window"), "{}", failed.panic);
}

/// The hold test on a relay keeping alice's 50th packet it owes bob: the
/// one packet [`HOLD`] lets the listener miss is the listener's alone, and
/// the measure fails the run on the packet kept.
#[tokio::test(start_paused = true)]
async fn the_hold_test_fails_on_a_relay_keeping_one_of_the_callers_packets() {
    let failed = expect_failure(async {
        let armed = Arc::new(AtomicBool::new(true));
        let anchored = keeping("anchored-media-variant-hold-kept", BOB_VOICE, 50, armed).await;
        held_and_resumed(anchored, &AtomicBool::new(false)).await;
    })
    .await;
    let head =
        "red because the media measure failed: media-pass-through measured (charged to relay)";
    assert!(failed.digest().starts_with(head), "{}", failed.panic);
    assert!(failed.panic.contains("lost-in-middle: "), "{}", failed.panic);
}

/// The hold test on a relay keeping alice's 50th packet it owes bob, the
/// measure of the packet kept waived on her stream: [`HOLD`] is alice's
/// alone, and bob, who misses 20 ms of her, fails the suite's listener
/// judgement.
#[tokio::test(start_paused = true)]
async fn the_hold_tests_listener_allowance_is_the_callers_alone() {
    let failed = expect_failure(async {
        let armed = Arc::new(AtomicBool::new(true));
        let anchored =
            keeping("anchored-media-variant-hold-callee-misses", BOB_VOICE, 50, armed).await;
        let scene = &anchored.scene;
        scene.alice.media().bind().await;
        let alices = scene.alice.media().ssrc();
        let why = "the test relay keeps alice's 50th packet it owes bob";
        let kept = WaiverScope::rule("media-pass-through", why).on_party("relay");
        scene.h.waive(kept.of_kind("lost-in-middle").on_stream(alices));
        held_and_resumed(anchored, &AtomicBool::new(false)).await;
    })
    .await;
    let bob = failed.panic.find("bob heard alice's clip in its call 1: ");
    let bob = bob.and_then(|at| failed.panic.get(at..)).unwrap_or_default();
    let longest = "longest silence 20 ms, longest silence past the 0 ms the measure accepts";
    assert!(bob.contains(longest), "{}", failed.panic);
}

/// The hold test on a relay keeping bob's first packet it forwards after
/// the resume, beside the one it drops before the resume is stated on his
/// side, the sequence gap it makes on bob's stream waived: alice's silence
/// is 40 ms, one packet past what [`HOLD`] accepts. The rules owe neither
/// packet while the resume's exchange is under way, so the gap gate, not
/// the media measure, holds them.
#[tokio::test(start_paused = true)]
async fn the_hold_test_fails_its_listener_one_packet_past_the_resume() {
    let failed = expect_failure(async {
        let armed = Arc::new(AtomicBool::new(false));
        let anchored =
            keeping("anchored-media-variant-hold-resume-kept", ALICE_VOICE, 1, armed.clone()).await;
        let scene = &anchored.scene;
        scene.alice.media().bind().await;
        scene.bob.media().bind().await;
        let bobs = scene.bob.media().ssrc();
        let why = "the test relay keeps bob's first packet it forwards after the resume";
        let gap = WaiverScope::rule("media-sequence", why).on_party("relay").of_kind("gap");
        scene.h.waive(gap.on_stream(bobs));
        held_and_resumed(anchored, &armed).await;
    })
    .await;
    let alice = failed.panic.find("alice heard bob's clip in its call 1: ");
    let alice = alice.and_then(|at| failed.panic.get(at..)).unwrap_or_default();
    let longest = "longest silence 40 ms, longest silence past the 20 ms the measure accepts";
    assert!(alice.contains(longest), "{}", failed.panic);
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
