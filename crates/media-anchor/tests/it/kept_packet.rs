//! A relay that keeps a packet it owes fails the anchored call's run: the
//! packet reached the relay with both legs settled and open toward the far
//! party, and never left it. The finding is the relay's, charged to it by
//! its name, not to the party that sent the packet.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use b2bua_harness::B2buaSut;
use scenario_harness::run::RunReport;
use scenario_harness::{expect_failure, Harness, WaiverScope};
use sip_net::SignalingNetwork;

use media_harness::{reference_clip, ClipName};

use crate::faulty_relay::{faulty, Fault};
use crate::scene::{Anchored, ALICE_MEDIA, ANSWER, BOB_MEDIA, BOB_VOICE, HOP, OFFER, SIDE_A};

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

/// The relay keeps one of alice's packets toward bob: the run fails on
/// rule 11, charged to the relay.
#[tokio::test(start_paused = true)]
async fn a_relay_that_keeps_an_owed_packet_fails_the_run_charged_to_the_relay() {
    let failed = expect_failure(async {
        talk_through_the_test_relay("anchored-kept-packet", |_| {}).await;
    })
    .await;
    let head = "red because media rule media-pass-through fired (charged to relay)";
    assert!(failed.digest().starts_with(head), "{}", failed.panic);
    assert!(failed.panic.contains("not-forwarded: reached 203.0.113.1:30000"), "{}", failed.panic);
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
/// run fails on rule 11 alone, charged to the relay.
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
    let head = "red because media rule media-pass-through fired (charged to relay)";
    assert!(failed.digest().starts_with(head), "{}", failed.panic);
    assert!(failed.panic.contains("not-forwarded: reached 203.0.113.1:30000"), "{}", failed.panic);
}

/// A waiver on the relay covers what it kept, and the gap its copies
/// show for it; the report keeps the finding.
#[tokio::test(start_paused = true)]
async fn a_waiver_on_the_relay_covers_the_packet_it_kept() {
    let report = talk_through_the_test_relay("anchored-kept-packet-waived", |h| {
        h.waive(
            WaiverScope::rule("media-pass-through", "the test relay keeps one").on_party("relay"),
        );
        h.waive(WaiverScope::rule("media-sequence", "its copies skip it").on_party("relay"));
    })
    .await;
    let kept: Vec<(&str, u64)> = report
        .media_findings()
        .iter()
        .filter(|f| f.kind.name() == "not-forwarded")
        .map(|f| (f.rule().token(), f.count))
        .collect();
    assert_eq!(kept, [("media-pass-through", 1)]);
}
