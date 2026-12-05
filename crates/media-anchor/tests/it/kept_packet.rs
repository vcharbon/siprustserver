//! A relay that keeps a packet it owes enters the media measure of the
//! anchored call's run (ADR-0079 §11): the packet reached the relay with
//! both legs settled and open toward the far party, and never left it.
//! Under the product's measure one packet passes, its 20 ms shown, ten in
//! a row pass, eleven fail by their ratio, and a whole stream kept fails
//! the run by its cut at the start; one packet fails where the test's
//! subject is that nothing is lost. The measure's finding is the relay's, charged to it by
//! its name, not to the party that sent the packet.

use std::net::SocketAddr;
use std::ops::Range;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use b2bua_harness::B2buaSut;
use scenario_harness::run::RunReport;
use scenario_harness::{expect_failure, Harness, ListenerQuality, WaiverScope};
use sip_net::SignalingNetwork;
use sip_net_testkit::RfcFinding;

use media_harness::{reference_clip, ClipName};

use crate::scene::{
    Anchored, ALICE_MEDIA, ALICE_VOICE, ANSWER, BOB_MEDIA, BOB_VOICE, HOP, OFFER, RELAY_IP, SIDE_A,
};
use scenario_harness::faulty_relay::{faulty, Fault};

/// The datagram toward bob the test relay keeps, counted from one: one in
/// the middle of alice's clip.
const KEPT: Range<usize> = 10..11;

/// Every datagram the relay's ports send passes but those toward `to`
/// numbered in `kept`, counted from one, which no port sends, so no record
/// shows them.
struct Keeps {
    to: SocketAddr,
    kept: Range<usize>,
    sent: AtomicUsize,
}

impl Fault for Keeps {
    fn send(&self, dst: SocketAddr) -> Option<SocketAddr> {
        let kept =
            dst == self.to && self.kept.contains(&(self.sent.fetch_add(1, Ordering::SeqCst) + 1));
        (!kept).then_some(dst)
    }
}

/// Alice and bob talk through an anchored call with media on the test
/// relay, which keeps the datagrams toward bob's media numbered in `kept`;
/// the run's measure is the product's, [`ListenerQuality::DEFAULT`], the
/// measure being the subject, and the scene's harness is given `prepare`
/// next; the run's report.
async fn talk_through_the_test_relay(
    name: &str,
    kept: Range<usize>,
    prepare: impl FnOnce(&Harness),
) -> RunReport {
    let to = BOB_VOICE.parse().unwrap();
    let anchored = Anchored::on_network(
        name,
        8,
        move |recorded| faulty(recorded, Arc::new(Keeps { to, kept, sent: AtomicUsize::new(0) })),
        |anchor| Arc::new(anchor),
        |bob_port| B2buaSut::route_all_to("127.0.0.1", bob_port),
    )
    .await;
    anchored.scene.h.listener_quality(ListenerQuality::DEFAULT);
    anchored.scene.h.measure_quality(ListenerQuality::DEFAULT);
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
    let report = talk_through_the_test_relay("anchored-kept-packet", KEPT, |_| {}).await;
    let kept: Vec<&RfcFinding> =
        report.rfc_findings().iter().filter(|f| f.rule == "media-pass-through").collect();
    assert_eq!(kept.len(), 1, "{kept:?}");
    assert!(kept[0].advisory, "{kept:?}");
    let side_a = SocketAddr::new(RELAY_IP, SIDE_A);
    assert_eq!(kept[0].charged, Some(side_a.to_string()), "{kept:?}");
    let figure = format!("lost-in-middle: {ALICE_VOICE} → {side_a} SSRC ");
    assert!(kept[0].detail.starts_with(&figure), "{kept:?}");
    assert!(kept[0].detail.contains(": kept 1 owed of the "), "{kept:?}");
    let middle = "lost in the middle 20 ms (";
    assert!(kept[0].detail.contains(middle), "{kept:?}");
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
        talk_through_the_test_relay("anchored-kept-packet-nothing-lost", KEPT, |h| {
            h.measure_quality(ListenerQuality::NOTHING_LOST);
        })
        .await;
    })
    .await;
    let head =
        "red because the media measure failed: media-pass-through measured (charged to relay)";
    assert!(failed.digest().starts_with(head), "{}", failed.panic);
    assert!(failed.panic.contains("lost in the middle 20 ms ("), "{}", failed.panic);
    let by_hole = "longest silence past the 0 ms the measure accepts";
    assert!(failed.panic.contains(by_hole), "{}", failed.panic);
}

/// Ten packets in a row kept in the middle of alice's stream: a silence of
/// 200 ms, which passes unnoticed, and a total within the 200 ms floor, so
/// its ratio is shown and not judged: the run passes.
#[tokio::test(start_paused = true)]
async fn a_relay_that_keeps_ten_owed_packets_in_a_row_passes_with_its_ratio_shown() {
    let report = talk_through_the_test_relay("anchored-kept-ten", 61..71, |_| {}).await;
    let kept: Vec<&RfcFinding> =
        report.rfc_findings().iter().filter(|f| f.rule == "media-pass-through").collect();
    assert_eq!(kept.len(), 1, "{kept:?}");
    assert!(kept[0].advisory, "{kept:?}");
    let figures = "lost in the middle 200 ms (8.3 % of what it owed), longest silence 200 ms";
    assert!(kept[0].detail.contains(figures), "{kept:?}");
}

/// Eleven packets in a row kept: 220 ms in all, past the floor, about 9 %
/// of what the relay owed, past the 5 % the measure accepts: the run fails
/// by the ratio, the figure and the threshold named.
#[tokio::test(start_paused = true)]
async fn a_relay_that_keeps_eleven_owed_packets_in_a_row_fails_by_the_ratio() {
    let failed = expect_failure(async {
        talk_through_the_test_relay("anchored-kept-eleven", 61..72, |_| {}).await;
    })
    .await;
    let head =
        "red because the media measure failed: media-pass-through measured (charged to relay)";
    assert!(failed.digest().starts_with(head), "{}", failed.panic);
    assert!(failed.panic.contains("lost in the middle 220 ms (9.1 % of"), "{}", failed.panic);
    let by_ratio = "9.1 % of what it owed lost in the middle, past the 5.0 % the measure accepts";
    assert!(failed.panic.contains(by_ratio), "{}", failed.panic);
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
        scene.h.listener_quality(ListenerQuality::DEFAULT);
        scene.h.measure_quality(ListenerQuality::DEFAULT);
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
        failed.panic.contains(&format!("cut-at-start: {ALICE_MEDIA} → {RELAY_IP}:{SIDE_A}")),
        "{}",
        failed.panic
    );
    assert!(!failed.panic.contains("lost-in-middle: "), "{}", failed.panic);
    let by_window = "cut at the start past the 500 ms start window";
    assert!(failed.panic.contains(by_window), "{}", failed.panic);
}

/// Where nothing past the anchored call's first packet may be lost, a
/// waiver on the relay covers the measure the packet it kept fails, and one
/// on bob the listener judgement; the gap the relay's copies show is a loss
/// that needs none, and the report keeps the finding and the measure's,
/// marked waived as the listener judgement's is.
#[tokio::test(start_paused = true)]
async fn a_waiver_on_the_relay_covers_the_packet_it_kept() {
    let report = talk_through_the_test_relay("anchored-kept-packet-waived", KEPT, |h| {
        h.listener_quality(ListenerQuality {
            start_window: Duration::from_millis(20),
            ..ListenerQuality::NOTHING_LOST
        });
        h.measure_quality(ListenerQuality::NOTHING_LOST);
        let kept = WaiverScope::rule("media-pass-through", "the test relay keeps one");
        h.waive(kept.on_party("relay").of_kind("lost-in-middle"));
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
    assert!(measured[0].detail.starts_with("waived: lost-in-middle: "), "{measured:?}");
}
