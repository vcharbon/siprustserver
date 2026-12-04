//! A relay that keeps a packet it owes enters the media measure of the
//! anchored call's run (ADR-0072 §11): the packet reached the relay with
//! both legs settled and open toward the far party, and never left it.
//! One packet passes, its 20 ms shown; a whole stream kept fails the run by
//! the measure, and so does one packet where the test's subject is that
//! nothing is lost. The measure's finding is the relay's, charged to it by
//! its name, not to the party that sent the packet.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use b2bua_harness::B2buaSut;
use scenario_harness::run::RunReport;
use scenario_harness::{expect_failure, Harness, ListenerQuality, WaiverScope};
use sip_net::SignalingNetwork;
use sip_net_testkit::RfcFinding;

use media_harness::{reference_clip, ClipName};

use crate::faulty_relay::{faulty, Fault};
use crate::scene::{
    Anchored, ALICE_MEDIA, ANSWER, BOB_MEDIA, BOB_VOICE, HOP, OFFER, RELAY_IP, SIDE_A,
};

/// The datagram toward bob the test relay keeps, counted from one: one in
/// the middle of alice's clip.
const KEPT: usize = 10;

/// Every datagram the relay's ports send passes but the [`KEPT`]th toward
/// `to`, which no port sends, so no record shows it.
struct KeepsOne {
    to: SocketAddr,
    sent: AtomicUsize,
}

impl Fault for KeepsOne {
    fn send(&self, dst: SocketAddr) -> Option<SocketAddr> {
        let kept = dst == self.to && self.sent.fetch_add(1, Ordering::SeqCst) + 1 == KEPT;
        (!kept).then_some(dst)
    }
}

/// The recorded network `recorded` as the test relay binds through it,
/// keeping one datagram toward `to`.
fn keeping_one_toward(recorded: Arc<dyn SignalingNetwork>, to: &str) -> Arc<dyn SignalingNetwork> {
    faulty(recorded, Arc::new(KeepsOne { to: to.parse().unwrap(), sent: AtomicUsize::new(0) }))
}

/// The recorded network `recorded` as the test relay binds through it,
/// keeping one datagram toward bob's media.
fn keeping_one_toward_bob(recorded: Arc<dyn SignalingNetwork>) -> Arc<dyn SignalingNetwork> {
    keeping_one_toward(recorded, BOB_VOICE)
}

/// Alice and bob talk through an anchored call with media on the test
/// relay, the scene's harness given `prepare` first; the run's report.
async fn talk_through_the_test_relay(name: &str, prepare: impl FnOnce(&Harness)) -> RunReport {
    let anchored = Anchored::on_network(
        name,
        8,
        keeping_one_toward_bob,
        |anchor| Arc::new(anchor),
        |bob_port| B2buaSut::route_all_to("127.0.0.1", bob_port),
    )
    .await;
    prepare(&anchored.scene.h);
    let mut dialog = anchored.call().establish().await;
    assert_eq!(anchored.scene.bob.media().addr(), BOB_VOICE.parse().unwrap());
    anchored.scene.hangup(&mut dialog).await;
    anchored.finish().await
}

/// The relay keeps one of alice's packets toward bob: the run passes, the
/// measure showing 20 ms lost in the middle of alice's stream, charged to
/// the relay's side A, and bob's judgement 20 ms never heard; the gap the
/// relay's copies show is a loss its kept packet explains. The packet of
/// bob's the relay drops before his side is stated is a note.
#[tokio::test(start_paused = true)]
async fn a_relay_that_keeps_one_owed_packet_passes_and_shows_its_20_ms() {
    let report = talk_through_the_test_relay("anchored-kept-packet", |_| {}).await;
    let kept: Vec<&RfcFinding> =
        report.rfc_findings().iter().filter(|f| f.rule == "media-pass-through").collect();
    assert_eq!(kept.len(), 1, "{kept:?}");
    assert!(kept[0].advisory, "{kept:?}");
    let side_a = SocketAddr::new(RELAY_IP, SIDE_A);
    assert_eq!(kept[0].charged, Some(side_a.to_string()), "{kept:?}");
    let figure = "kept 1 of the";
    assert!(kept[0].detail.contains(figure), "{kept:?}");
    let split = "cut at the start 0 ms, lost in the middle 20 ms (";
    assert!(kept[0].detail.contains(split), "{kept:?}");
    let heard = report.rfc_findings().iter().filter(|f| f.rule.starts_with("listener-"));
    let bob: Vec<&RfcFinding> = heard.filter(|f| f.lane == "bob-media").collect();
    assert_eq!(bob.len(), 1, "{:#?}", report.rfc_findings());
    assert!(bob[0].detail.contains("lost in the middle 20 ms ("), "{bob:?}");
    let kinds: Vec<(&str, bool)> = report
        .media_findings()
        .iter()
        .filter(|f| f.from.ip() == RELAY_IP || f.to.ip() == RELAY_IP)
        .map(|f| (f.kind.name(), f.gates()))
        .collect();
    assert_eq!(kinds, [("dropped", false), ("not-forwarded", false), ("loss", false)]);
}

/// A test whose subject is that nothing is lost tightens the measure in the
/// one place: the one packet the relay keeps fails the run, by the measure,
/// charged to the relay.
#[tokio::test(start_paused = true)]
async fn a_relay_that_keeps_one_owed_packet_fails_a_run_where_nothing_may_be_lost() {
    let failed = expect_failure(async {
        talk_through_the_test_relay("anchored-kept-packet-nothing-lost", |h| {
            h.listener_quality(ListenerQuality::NOTHING_LOST);
        })
        .await;
    })
    .await;
    let head =
        "red because the media measure failed: media-pass-through measured (charged to relay)";
    assert!(failed.digest().starts_with(head), "{}", failed.panic);
    assert!(failed.panic.contains("lost in the middle 20 ms ("), "{}", failed.panic);
    assert!(failed.panic.contains("past the 0 ms the judgement accepts"), "{}", failed.panic);
}

/// Every datagram the relay's ports send toward `to` is kept: no copy
/// shows a gap.
struct KeepsAll {
    to: SocketAddr,
}

impl Fault for KeepsAll {
    fn send(&self, dst: SocketAddr) -> Option<SocketAddr> {
        (dst != self.to).then_some(dst)
    }
}

/// The test relay's network, keeping every datagram toward bob's player at
/// [`BOB_MEDIA`].
fn keeping_all_toward_bobs_player(
    recorded: Arc<dyn SignalingNetwork>,
) -> Arc<dyn SignalingNetwork> {
    faulty(recorded, Arc::new(KeepsAll { to: BOB_MEDIA.parse().unwrap() }))
}

/// Bob's 183 states `P-Early-Media: recvonly`, which lets alice's early
/// media cross toward him, and his 200 answers `sendrecv`, otherwise than
/// the early answer. The test relay keeps every packet of alice's toward
/// bob, all before the 200, from the first: no copy shows a gap, and the
/// run fails by the measure, the 2 s kept a cut at the start past its
/// window, charged to the relay.
#[tokio::test(start_paused = true)]
async fn a_relay_that_keeps_owed_early_media_before_a_2xx_that_answers_otherwise_fails_the_run() {
    let failed = expect_failure(async {
        let anchored = Anchored::on_network(
            "anchored-kept-early-media",
            8,
            keeping_all_toward_bobs_player,
            |anchor| Arc::new(anchor),
            |bob_port| B2buaSut::route_all_to("127.0.0.1", bob_port),
        )
        .await;
        let scene = &anchored.scene;
        let alice = anchored.player("alice-media", ALICE_MEDIA).await;
        let bob = anchored.player("bob-media", BOB_MEDIA).await;
        let mut call =
            scene.alice.invite(&scene.bob).with_sdp(OFFER).through(scene.b2bua.addr).send().await;
        let mut uas = scene.bob.receive("INVITE").await;
        let progress =
            uas.respond(183, "Session Progress").with_header("P-Early-Media", "recvonly");
        progress.with_sdp(ANSWER).await;
        call.expect(183).await;
        scene.h.advance(HOP).await;
        let plays = alice.say(reference_clip(ClipName::Alice), anchored.at(SIDE_A));
        scene.h.advance(Duration::from_secs(2)).await;
        plays.await.unwrap();
        uas.respond(200, "OK").with_sdp(ANSWER).await;
        call.expect(200).await;
        let mut dialog = call.ack().await;
        scene.bob.receive("ACK").await;
        scene.h.advance(HOP).await;
        alice.stop().await;
        bob.stop().await;
        scene.hangup(&mut dialog).await;
        anchored.finish().await;
    })
    .await;
    let head =
        "red because the media measure failed: media-pass-through measured (charged to relay)";
    assert!(failed.digest().starts_with(head), "{}", failed.panic);
    assert!(
        failed.panic.contains(&format!("not-forwarded: {ALICE_MEDIA} → {RELAY_IP}:{SIDE_A}")),
        "{}",
        failed.panic
    );
    assert!(failed.panic.contains("lost in the middle 0 ms"), "{}", failed.panic);
    assert!(failed.panic.contains("past the 500 ms start window"), "{}", failed.panic);
}

/// Where nothing past the anchored call's first packet may be lost, a
/// waiver on the relay covers the measure the packet it kept fails, and one
/// on bob the listener judgement; the gap the relay's copies show is a loss
/// that needs none, and the report keeps the finding and the measure's,
/// marked waived as the listener judgement's is.
#[tokio::test(start_paused = true)]
async fn a_waiver_on_the_relay_covers_the_packet_it_kept() {
    let report = talk_through_the_test_relay("anchored-kept-packet-waived", |h| {
        h.listener_quality(ListenerQuality {
            start_window: Duration::from_millis(20),
            ..ListenerQuality::NOTHING_LOST
        });
        h.waive(
            WaiverScope::rule("media-pass-through", "the test relay keeps one").on_party("relay"),
        );
        h.waive(WaiverScope::rule("listener-heard", "bob misses it").on_party("bob"));
    })
    .await;
    let kept: Vec<(&str, u64)> = report
        .media_findings()
        .iter()
        .filter(|f| f.kind.name() == "not-forwarded")
        .map(|f| (f.rule().token(), f.count))
        .collect();
    assert_eq!(kept, [("media-pass-through", 1)]);
    let measured: Vec<&RfcFinding> =
        report.rfc_findings().iter().filter(|f| f.rule == "media-pass-through").collect();
    assert_eq!(measured.len(), 1, "{measured:?}");
    assert!(measured[0].advisory, "{measured:?}");
    assert!(measured[0].detail.starts_with("waived: not-forwarded: "), "{measured:?}");
}
