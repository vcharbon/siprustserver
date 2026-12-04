//! What a route's features let cross before the answer, each way
//! ([`MediaBeforeAnswer`]), on an anchored call whose callee sends early
//! media on a 183 and whose caller sends media before the 200: a way the
//! route withholds carries nothing until the 200, the relay counting what
//! it withholds, and a `P-Early-Media` narrows what is left (RFC 5009);
//! from the 200 on both ways cross. Where the header closes a way, the
//! packets sent that way break the media rules' direction, on purpose. A
//! way the route alone withholds is no statement on the wire, so the media
//! measure counts what the relay withholds as a cut at the start of that
//! party's stream, past its window, charged to the relay as `cut-at-start`:
//! that shape is waived on that stream alone, and what the relay keeps of
//! it after the 200 is a loss in the middle the measure judges.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use b2bua::anchor::{Crossing, MediaBeforeAnswer, MediaSource, MediaSources};
use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{CallTreatment, NewCallResponse, RouteDecision, ScriptedDecisionEngine};
use b2bua_harness::{B2buaSut, B2buaSutBuilder};
use media_harness::player::Player;
use media_harness::ClipName;
use media_relay_core::{Direction, Side};
use scenario_harness::{
    expect_failure, ListenerQuality, RunReport, ServerTxn, Transaction, WaiverScope,
};
use sip_net::{SignalingNetwork, UdpPacket};
use tokio::time::Instant;

use crate::learned_source::translated;
use crate::scene::{Anchored, ALICE_MEDIA, ANSWER, BOB_MEDIA, HOP, OFFER, RELAY_IP, SIDE_A};
use scenario_harness::faulty_relay::{faulty, Fault};

/// What each party hears, alice first.
type Heard = (Option<ClipName>, Option<ClipName>);

const BOTH_WAYS: Heard = (Some(ClipName::Bob), Some(ClipName::Alice));
const TOWARD_ALICE: Heard = (Some(ClipName::Bob), None);
const TOWARD_BOB: Heard = (None, Some(ClipName::Alice));
const NEITHER_WAY: Heard = (None, None);

const ALLOWED: Crossing = Crossing::Allowed;
const WITHHELD: Crossing = Crossing::Withheld;

/// The route to bob at `bob_port`, its features stating `policy` and
/// `sources`.
fn route(bob_port: u16, policy: MediaBeforeAnswer, sources: MediaSources) -> RouteDecision {
    let mut route = route_to("127.0.0.1", bob_port);
    route.features.media_before_answer = Some(policy);
    route.features.media_sources = Some(sources);
    route
}

/// A B2BUA routing every call to bob, its route's features stating
/// `policy`, both sources stated.
fn routed(bob_port: u16, policy: MediaBeforeAnswer) -> B2buaSutBuilder {
    let decision = ScriptedDecisionEngine::builder().fallback(move |_| {
        NewCallResponse::Route(route(bob_port, policy, MediaSources::default()))
    });
    B2buaSut::builder(Arc::new(decision.build()))
}

/// The policy letting the caller's media cross before the answer as
/// `from_caller` states, the callee's as `from_callee`.
fn policy(from_caller: Crossing, from_callee: Crossing) -> MediaBeforeAnswer {
    MediaBeforeAnswer { from_caller, from_callee }
}

/// The waivers of the direction rule for a `P-Early-Media` stating
/// `early_media`: on the party whose way it closes and who sends anyway.
fn waive_early_media(anchored: &Anchored, early_media: Option<&str>) {
    let why = "the party sends early media that P-Early-Media closes";
    let rule = |party| WaiverScope::rule("media-direction", why).on_party(party);
    if matches!(early_media, Some("recvonly" | "inactive")) {
        anchored.scene.h.waive(rule("bob-media"));
    }
    if matches!(early_media, Some("sendonly" | "inactive")) {
        anchored.scene.h.waive(rule("alice-media"));
    }
}

/// The waiver of the relay's `cut-at-start` on `party`'s stream, whose way
/// the route withholds before the answer, of the packets that reached the
/// relay up to the final response of `opening`, the B2BUA's INVITE toward
/// the callee, reaching the B2BUA: the answer that ends the withholding.
/// The measure fails the cut the relay makes at the stream's start; a
/// packet that reached it after is owed, judged as any other.
fn withheld(party: &Player, opening: Transaction) -> WaiverScope {
    let why = "the route withholds this party's media before the answer, unstated on the wire";
    let waiver = WaiverScope::rule("media-pass-through", why).on_party("relay");
    waiver.cut_until_answered(opening).on_stream(party.ssrc())
}

/// The waivers of the relay's `cut-at-start` on the streams of `alice`
/// and `bob` whose way `policy` withholds and a `P-Early-Media` stating
/// `early_media` lets (RFC 5009), each up to the 200 to `invite` reaching
/// the B2BUA, given once it has: a way the header closes is charged to the
/// party that sends on it, and the relay owes nothing on it.
fn waive_withheld_by(
    anchored: &Anchored,
    (policy, early_media): (MediaBeforeAnswer, Option<&str>),
    (alice, bob): (&Player, &Player),
    invite: &ServerTxn,
) {
    let toward_bob = matches!(early_media, None | Some("sendrecv" | "recvonly"));
    let toward_alice = matches!(early_media, None | Some("sendrecv" | "sendonly"));
    if policy.from_caller == WITHHELD && toward_bob {
        anchored.scene.h.waive(withheld(alice, invite.transaction()));
    }
    if policy.from_callee == WITHHELD && toward_alice {
        anchored.scene.h.waive(withheld(bob, invite.transaction()));
    }
}

/// A call routed under `policy`, bob's 183 stating `early_media`: before
/// the 200 alice and bob hear `early`, and the relay counts as withheld
/// the media of each party whose way it closed; after it both ways cross.
async fn crossing_before_the_answer(
    name: &str,
    policy: MediaBeforeAnswer,
    early_media: Option<&str>,
    early: Heard,
) {
    let anchored = Anchored::with(name, 8, |port| routed(port, policy)).await;
    let scene = &anchored.scene;
    waive_early_media(&anchored, early_media);
    let alice = anchored.player("alice-media", ALICE_MEDIA).await;
    let bob = anchored.player("bob-media", BOB_MEDIA).await;
    let mut call =
        scene.alice.invite(&scene.bob).with_sdp(OFFER).through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    let progress = uas.respond(183, "Session Progress");
    let progress = match early_media {
        Some(direction) => progress.with_header("P-Early-Media", direction),
        None => progress,
    };
    progress.with_sdp(ANSWER).await;
    call.expect(183).await;
    scene.h.advance(HOP).await;
    assert_eq!(anchored.exchange(&alice, &bob).await, early, "before the 200");
    let report = anchored.relay.query(anchored.session()).await.unwrap().unwrap();
    let withheld = |side| report.side(side).unwrap().counters.dropped_withheld;
    assert_eq!(withheld(Side::A) > 0, early.1.is_none(), "alice's media counted withheld");
    assert_eq!(withheld(Side::B) > 0, early.0.is_none(), "bob's media counted withheld");

    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    waive_withheld_by(&anchored, (policy, early_media), (&alice, &bob), &uas);
    let mut dialog = call.ack().await;
    scene.bob.receive("ACK").await;
    scene.h.advance(HOP).await;
    assert_eq!(anchored.exchange(&alice, &bob).await, BOTH_WAYS, "after the 200");
    alice.stop().await;
    bob.stop().await;
    scene.hangup(&mut dialog).await;
    scene.h.advance(HOP).await;
    assert_eq!(anchored.sessions().await, 0);
    anchored.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_route_that_allows_both_ways_carries_early_media_both_ways() {
    let both = policy(ALLOWED, ALLOWED);
    crossing_before_the_answer("before-answer-allowed", both, None, BOTH_WAYS).await;
}

#[tokio::test(start_paused = true)]
async fn the_callers_media_withheld_crosses_from_the_200_and_early_media_reaches_her() {
    let caller = policy(WITHHELD, ALLOWED);
    crossing_before_the_answer("before-answer-from-caller", caller, None, TOWARD_ALICE).await;
}

#[tokio::test(start_paused = true)]
async fn the_callees_media_withheld_crosses_from_the_200_and_the_callers_reaches_him() {
    let callee = policy(ALLOWED, WITHHELD);
    crossing_before_the_answer("before-answer-from-callee", callee, None, TOWARD_BOB).await;
}

#[tokio::test(start_paused = true)]
async fn both_ways_withheld_carry_nothing_until_the_200() {
    let both = policy(WITHHELD, WITHHELD);
    crossing_before_the_answer("before-answer-neither", both, None, NEITHER_WAY).await;
}

/// `P-Early-Media: recvonly` lets only alice's media toward bob, which the
/// route withholds: nothing crosses.
#[tokio::test(start_paused = true)]
async fn recvonly_early_media_on_a_route_that_withholds_the_callers_media_carries_nothing() {
    let caller = policy(WITHHELD, ALLOWED);
    let name = "before-answer-from-caller-recvonly";
    crossing_before_the_answer(name, caller, Some("recvonly"), NEITHER_WAY).await;
}

/// `P-Early-Media: sendonly` lets only bob's media toward alice, which the
/// route withholds: nothing crosses.
#[tokio::test(start_paused = true)]
async fn sendonly_early_media_on_a_route_that_withholds_the_callees_media_carries_nothing() {
    let callee = policy(ALLOWED, WITHHELD);
    let name = "before-answer-from-callee-sendonly";
    crossing_before_the_answer(name, callee, Some("sendonly"), NEITHER_WAY).await;
}

/// `P-Early-Media: sendrecv` lets both ways; the route still withholds
/// its own.
#[tokio::test(start_paused = true)]
async fn early_media_that_allows_more_than_the_route_does_not_widen_it() {
    let name = "before-answer-from-caller-sendrecv";
    let caller = policy(WITHHELD, ALLOWED);
    crossing_before_the_answer(name, caller, Some("sendrecv"), TOWARD_ALICE).await;
    let name = "before-answer-from-callee-sendrecv";
    let callee = policy(ALLOWED, WITHHELD);
    crossing_before_the_answer(name, callee, Some("sendrecv"), TOWARD_BOB).await;
    let name = "before-answer-neither-sendrecv";
    let both = policy(WITHHELD, WITHHELD);
    crossing_before_the_answer(name, both, Some("sendrecv"), NEITHER_WAY).await;
}

/// Every datagram the relay's ports send passes but each fourth toward
/// `to`.
struct KeepsEachFourth {
    to: SocketAddr,
    sent: AtomicUsize,
}

impl Fault for KeepsEachFourth {
    fn send(&self, dst: SocketAddr) -> Option<SocketAddr> {
        let fourth = dst == self.to && self.sent.fetch_add(1, Ordering::SeqCst) % 4 == 3;
        (!fourth).then_some(dst)
    }
}

/// Every datagram the relay's ports send passes but the first `n` toward
/// `to`.
struct KeepsFirst {
    to: SocketAddr,
    n: usize,
    sent: AtomicUsize,
}

impl Fault for KeepsFirst {
    fn send(&self, dst: SocketAddr) -> Option<SocketAddr> {
        let kept = dst == self.to && self.sent.fetch_add(1, Ordering::SeqCst) < self.n;
        (!kept).then_some(dst)
    }
}

/// The instant the callee's 200 reaches the B2BUA, once it is sent: what
/// a fault reads to act from the opening on.
#[derive(Default)]
struct Opened(Mutex<Option<Instant>>);

impl Opened {
    fn at(&self) -> Option<Instant> {
        *self.0.lock().unwrap()
    }
}

/// The relay never reads the datagrams from `from` that reach it within
/// `span` of the 200 reaching the B2BUA.
struct ReadsLate {
    from: SocketAddr,
    span: Duration,
    opened: Arc<Opened>,
}

impl Fault for ReadsLate {
    fn read(&self, packet: UdpPacket) -> Option<UdpPacket> {
        let now = Instant::now();
        let late = self.opened.at().is_some_and(|at| now >= at && now < at + self.span);
        (!(late && packet.src == self.from)).then_some(packet)
    }
}

/// The time alice talks before bob sends his 200: one packet of hers
/// reaches the relay 1 ms after the 200 reaches the B2BUA, both a media
/// and a signalling transit after they are sent.
const TALKED_BEFORE_THE_200: Duration = Duration::from_millis(999);

/// The route withholds alice's media before the answer, the cut it makes
/// at her stream's start waived up to the 200 reaching the B2BUA; alice
/// talks across the 200, one packet of hers reaching the relay 1 ms after
/// the 200 reaches the B2BUA ([`TALKED_BEFORE_THE_200`]); the relay reads
/// and sends what it owes bob through the fault `faulted` builds on the
/// instant the 200 reaches the B2BUA. The run's report, under the
/// product's quality where `product`, its listener judgement and its
/// measure, over every flow and listener of the run, else the suite's.
async fn withheld_then(
    name: &str,
    faulted: impl FnOnce(Arc<Opened>) -> Arc<dyn Fault>,
    product: bool,
) -> RunReport {
    let opened = Arc::new(Opened::default());
    let fault = faulted(opened.clone());
    let caller = policy(WITHHELD, ALLOWED);
    let network = move |recorded| -> Arc<dyn SignalingNetwork> { faulty(recorded, fault) };
    let anchored = Anchored::on_network(
        name,
        8,
        network,
        |anchor| Arc::new(anchor),
        |port| routed(port, caller),
    )
    .await;
    let scene = &anchored.scene;
    if product {
        scene.h.listener_quality(ListenerQuality::DEFAULT);
        scene.h.measure_quality(ListenerQuality::DEFAULT);
    }
    let alice = anchored.player("alice-media", ALICE_MEDIA).await;
    let bob = anchored.player("bob-media", BOB_MEDIA).await;
    let mut call =
        scene.alice.invite(&scene.bob).with_sdp(OFFER).through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(183, "Session Progress").with_sdp(ANSWER).await;
    call.expect(183).await;
    scene.h.advance(HOP).await;
    let talking = alice.say(media_harness::reference_clip(ClipName::Alice), anchored.at(SIDE_A));
    scene.h.advance(TALKED_BEFORE_THE_200).await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    *opened.0.lock().unwrap() = Some(Instant::now() + HOP);
    call.expect(200).await;
    waive_withheld_by(&anchored, (caller, None), (&alice, &bob), &uas);
    let mut dialog = call.ack().await;
    scene.bob.receive("ACK").await;
    talking.await.unwrap();
    scene.h.advance(HOP * 2).await;
    assert_eq!(anchored.exchange(&alice, &bob).await, BOTH_WAYS, "after the 200");
    alice.stop().await;
    bob.stop().await;
    scene.hangup(&mut dialog).await;
    scene.h.advance(HOP).await;
    anchored.finish().await
}

/// [`withheld_then`], the relay keeping the first `n` packets of alice's
/// it owes bob from the 200.
async fn withheld_then_kept(name: &str, n: usize, product: bool) -> RunReport {
    let to = BOB_MEDIA.parse().unwrap();
    let keeps =
        move |_| -> Arc<dyn Fault> { Arc::new(KeepsFirst { to, n, sent: AtomicUsize::new(0) }) };
    withheld_then(name, keeps, product).await
}

/// [`withheld_then`], the relay reading none of alice's packets that reach
/// it within `span` of the 200 reaching the B2BUA.
async fn withheld_then_read_late(name: &str, span: Duration) -> RunReport {
    let from = ALICE_MEDIA.parse().unwrap();
    let late = move |opened| -> Arc<dyn Fault> { Arc::new(ReadsLate { from, span, opened }) };
    withheld_then(name, late, false).await
}

/// Alice talks across the 200 and the relay reads her from the 200 on:
/// every packet it kept reached it by the 200 reaching the B2BUA, inside
/// the waiver, and the run passes under the suite's strict quality.
#[tokio::test(start_paused = true)]
async fn a_relay_reading_the_caller_from_the_200_passes_her_withheld_start() {
    let report = withheld_then_read_late("before-answer-read-from-the-200", Duration::ZERO).await;
    let cut = report.rfc_findings().iter().find(|f| f.detail.contains("cut-at-start: "));
    assert!(cut.is_some_and(|f| f.detail.starts_with("waived: ")), "{cut:?}");
}

/// Alice talks across the 200 and the relay reads none of her packets
/// reaching it in the one media transit after the 200 reaches the B2BUA:
/// they reached it after the bound of the waiver, which does not cover
/// them, though she sent them before it, and the run fails.
#[tokio::test(start_paused = true)]
async fn a_relay_reading_the_caller_one_transit_late_fails_past_her_withheld_start() {
    let failed = expect_failure(async {
        let transit = Duration::from_millis(scenario_harness::SIMULATED_TRANSIT_DELAY_MS);
        withheld_then_read_late("before-answer-read-one-transit-late", transit).await;
    })
    .await;
    let head =
        "red because the media measure failed: media-pass-through measured (charged to relay)";
    assert!(failed.digest().starts_with(head), "{}", failed.panic);
    assert!(failed.panic.contains("kept 5 owed arrived after "), "{}", failed.panic);
}

/// The panic of a run [`withheld_then_kept`] fails, `n` kept.
async fn failed_kept(name: &str, n: usize, product: bool) -> String {
    let failed = expect_failure(async move {
        withheld_then_kept(name, n, product).await;
    })
    .await;
    let head =
        "red because the media measure failed: media-pass-through measured (charged to relay)";
    assert!(failed.digest().starts_with(head), "{}", failed.panic);
    let after = " ms, the bound of the waiver of its cut";
    assert!(failed.panic.contains(after), "{}", failed.panic);
    failed.panic
}

/// The cut waived up to the 200, nothing kept after it: the run passes
/// under the suite's strict quality.
#[tokio::test(start_paused = true)]
async fn a_withheld_start_waived_up_to_the_200_passes_when_nothing_is_kept_after_it() {
    let report = withheld_then_kept("before-answer-kept-none-after", 0, false).await;
    let measured = report.rfc_findings().iter().filter(|f| f.rule == "media-pass-through");
    assert!(
        measured.clone().all(|f| f.detail.starts_with("waived: ")),
        "{:?}",
        measured.collect::<Vec<_>>()
    );
}

/// One packet sent after the 200 reached the B2BUA and kept: outside the
/// waiver, it fails the run under the suite's strict quality.
#[tokio::test(start_paused = true)]
async fn one_packet_kept_after_the_200_is_outside_the_waiver_of_the_withheld_start() {
    let panic = failed_kept("before-answer-kept-one-after", 1, false).await;
    assert!(panic.contains("kept 1 owed arrived after "), "{panic}");
}

/// Under the product's quality, 25 packets kept after the 200 are a cut of
/// 500 ms, its window: degraded, the run passes; 26 fail it.
#[tokio::test(start_paused = true)]
async fn under_the_product_quality_a_cut_after_the_200_is_judged_by_its_window() {
    let report = withheld_then_kept("before-answer-kept-25-after", 25, true).await;
    let after =
        report.rfc_findings().iter().find(|f| f.detail.contains("kept 25 owed arrived after"));
    assert!(after.is_some_and(|f| f.advisory && f.detail.starts_with("degraded: ")), "{after:?}");
    let panic = failed_kept("before-answer-kept-26-after", 26, true).await;
    assert!(panic.contains("cut at the start 520 ms, cut at the start past the 500 ms"), "{panic}");
}

/// Under the product's quality, 50 and 75 packets kept after the 200, 1 s
/// and 1.5 s, fail the run.
#[tokio::test(start_paused = true)]
async fn fifty_or_seventy_five_packets_kept_after_the_200_fail_the_run() {
    for n in [50, 75] {
        let panic = failed_kept(&format!("before-answer-kept-{n}-after"), n, true).await;
        assert!(panic.contains(&format!("kept {n} owed arrived after ")), "{panic}");
    }
}

/// The route withholds alice's media before the answer, the cut it makes
/// at her stream's start waived; after the 200 the relay keeps each fourth
/// packet of her stream it owes bob: a loss in the middle the waiver does
/// not cover, so the run fails by the measure, under the product's own,
/// naming the figure and the threshold.
#[tokio::test(start_paused = true)]
async fn a_waiver_of_the_withheld_start_leaves_a_loss_after_the_200_to_the_measure() {
    let failed = expect_failure(async {
        let to = BOB_MEDIA.parse().unwrap();
        let fault = move |_| -> Arc<dyn Fault> {
            Arc::new(KeepsEachFourth { to, sent: AtomicUsize::new(0) })
        };
        withheld_then("before-answer-kept-after-the-200", fault, true).await;
    })
    .await;
    let head =
        "red because the media measure failed: media-pass-through measured (charged to relay)";
    assert!(failed.digest().starts_with(head), "{}", failed.panic);
    let middle = format!("lost-in-middle: {ALICE_MEDIA} → {RELAY_IP}:{SIDE_A} SSRC ");
    assert!(failed.panic.contains(&middle), "{}", failed.panic);
    let by_ratio = "24.7 % of what it owed lost in the middle, past the 5.0 % the measure accepts";
    assert!(failed.panic.contains(by_ratio), "{}", failed.panic);
    assert!(!failed.panic.contains("cut-at-start: "), "{}", failed.panic);
}

/// Both ways withheld: each side is told `inactive` at its party's own
/// address, never closed, so that the answer changes only its direction.
#[tokio::test(start_paused = true)]
async fn both_ways_withheld_tell_each_side_inactive_at_its_partys_address() {
    let both = policy(WITHHELD, WITHHELD);
    let anchored = Anchored::with("before-answer-inactive", 8, |port| routed(port, both)).await;
    let scene = &anchored.scene;
    let mut call =
        scene.alice.invite(&scene.bob).with_sdp(OFFER).through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(183, "Session Progress").with_sdp(ANSWER).await;
    call.expect(183).await;
    scene.h.advance(HOP).await;
    let held = |report: &media_relay_core::SessionReport, side| {
        let stated = report.side(side).and_then(|s| s.stated).unwrap();
        (stated.rtp, stated.direction)
    };
    let report = anchored.relay.query(anchored.session()).await.unwrap().unwrap();
    assert_eq!(held(&report, Side::A), (ALICE_MEDIA.parse().unwrap(), Direction::Inactive));
    assert_eq!(held(&report, Side::B), (BOB_MEDIA.parse().unwrap(), Direction::Inactive));

    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    scene.bob.receive("ACK").await;
    scene.h.advance(HOP).await;
    let report = anchored.relay.query(anchored.session()).await.unwrap().unwrap();
    assert_eq!(held(&report, Side::A), (ALICE_MEDIA.parse().unwrap(), Direction::SendRecv));
    assert_eq!(held(&report, Side::B), (BOB_MEDIA.parse().unwrap(), Direction::SendRecv));
    scene.hangup(&mut dialog).await;
    anchored.finish().await;
}

/// Where alice's translator sends her media from: not her stated address.
const ALICE_SOURCE: &str = "192.0.2.78:41002";

/// Alice behind a translator on a learned side, her own media withheld by
/// the route: the relay takes her source from media it forwards nowhere,
/// so bob's early media reaches her real source; the 200's statement
/// changes only her side's direction, so her source is held and both ways
/// cross.
#[tokio::test(start_paused = true)]
async fn a_learned_caller_whose_media_the_route_withholds_keeps_her_source_past_the_200() {
    let caller = policy(WITHHELD, ALLOWED);
    let learned = MediaSources { caller: MediaSource::Learned, callee: MediaSource::Stated };
    let anchored = Anchored::with("before-answer-learned-caller", 8, |port| {
        let decision = ScriptedDecisionEngine::builder()
            .fallback(move |_| NewCallResponse::Route(route(port, caller, learned)));
        B2buaSut::builder(Arc::new(decision.build()))
    })
    .await;
    let scene = &anchored.scene;
    scene.h.waive(translated("alice-translated"));
    scene.h.waive(translated("relay"));
    let stated = anchored.player("alice-stated", ALICE_MEDIA).await;
    let alice = anchored.player("alice-translated", ALICE_SOURCE).await;
    let bob = anchored.player("bob-media", BOB_MEDIA).await;
    let mut call =
        scene.alice.invite(&scene.bob).with_sdp(OFFER).through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(183, "Session Progress").with_sdp(ANSWER).await;
    call.expect(183).await;
    scene.h.advance(HOP).await;
    assert_eq!(anchored.exchange(&alice, &bob).await, TOWARD_ALICE, "at her real source");
    let report = anchored.relay.query(anchored.session()).await.unwrap().unwrap();
    let side_a = report.side(Side::A).unwrap();
    assert_eq!(side_a.learned.rtp, Some(ALICE_SOURCE.parse().unwrap()));
    assert!(side_a.counters.dropped_withheld > 0, "her own media is withheld");

    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    scene.bob.receive("ACK").await;
    scene.h.advance(HOP).await;
    let report = anchored.relay.query(anchored.session()).await.unwrap().unwrap();
    let side_a = report.side(Side::A).unwrap();
    assert_eq!(side_a.stated.map(|s| s.direction), Some(Direction::SendRecv), "the 200 stated");
    assert_eq!(side_a.learned.rtp, Some(ALICE_SOURCE.parse().unwrap()), "held past the 200");
    assert_eq!(anchored.exchange(&alice, &bob).await, BOTH_WAYS, "after the 200");
    assert_eq!(stated.heard().packets, 0, "never her stated address once her source is taken");
    stated.stop().await;
    alice.stop().await;
    bob.stop().await;
    scene.hangup(&mut dialog).await;
    anchored.finish().await;
}

/// The port carol, the second destination, listens on.
const CAROL_PORT: u16 = 5073;
const CAROL_MEDIA: &str = "198.51.100.30:5006";
/// Carol's answer: the stream received at [`CAROL_MEDIA`].
const CAROL_ANSWER: &str = "v=0\r\no=carol 3108844564 3108844564 IN IP4 198.51.100.30\r\n\
                            s=-\r\nc=IN IP4 198.51.100.30\r\nt=0 0\r\nm=audio 5006 RTP/AVP 0\r\n";

/// The first route withholds alice's media before the answer and bob's
/// early media reaches her alone; bob refuses the call, and the route to
/// carol states no policy: carol's early media and alice's cross both ways
/// before carol's 200.
#[tokio::test(start_paused = true)]
async fn a_reroute_replaces_the_policy_with_its_own() {
    let caller = policy(WITHHELD, ALLOWED);
    let anchored = Anchored::with("before-answer-reroute", 8, move |bob_port| {
        let decision = ScriptedDecisionEngine::builder()
            .fallback(move |_| {
                let mut first = route(bob_port, caller, Default::default());
                first.callback_context = Some("ctx".into());
                NewCallResponse::Route(first)
            })
            .on_failure(move |_| CallTreatment::Route(route_to("127.0.0.1", CAROL_PORT)))
            .build();
        B2buaSut::builder(Arc::new(decision))
    })
    .await;
    let scene = &anchored.scene;
    let carol = scene.h.agent("carol", &format!("127.0.0.1:{CAROL_PORT}")).await;
    let alice = anchored.player("alice-media", ALICE_MEDIA).await;
    let bob = anchored.player("bob-media", BOB_MEDIA).await;
    let carol_media = anchored.player("carol-media", CAROL_MEDIA).await;
    let mut call =
        scene.alice.invite(&scene.bob).with_sdp(OFFER).through(scene.b2bua.addr).send().await;
    let mut first = scene.bob.receive("INVITE").await;
    first.respond(183, "Session Progress").with_sdp(ANSWER).await;
    call.expect(183).await;
    scene.h.advance(HOP).await;
    assert_eq!(anchored.exchange(&alice, &bob).await, TOWARD_ALICE, "bob's attempt");
    first.respond(486, "Busy Here").await;
    scene.bob.receive("ACK").await;
    scene.h.waive(withheld(&alice, first.transaction()));

    let mut second = carol.receive("INVITE").await;
    second.respond(183, "Session Progress").with_sdp(CAROL_ANSWER).await;
    call.expect(183).await;
    scene.h.advance(HOP).await;
    assert_eq!(anchored.exchange(&alice, &carol_media).await, BOTH_WAYS, "carol's attempt");
    second.respond(200, "OK").with_sdp(CAROL_ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    carol.receive("ACK").await;
    scene.h.advance(HOP).await;
    assert_eq!(anchored.exchange(&alice, &carol_media).await, BOTH_WAYS, "after the 200");
    alice.stop().await;
    bob.stop().await;
    carol_media.stop().await;
    let mut bye = dialog.bye().await;
    carol.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    anchored.finish().await;
}
