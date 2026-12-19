//! The canonical call's media variant on a direct call, no element in the
//! path: each party binds its media through the run's media view, states it
//! in its description, says its own clip from the answer to the BYE, and the
//! run's end judges what each heard and the media rules over both streams.
//! A call that does not ask binds nothing.

use std::time::Duration;

use media_harness::ClipName;
use scenario_harness::callflow::{self, Call};
use scenario_harness::run::RunReport;
use scenario_harness::{expect_failure, Agent, Harness, Inbound};
use sip_net_testkit::{MediaEvent, MEDIA_TAG};

/// One clip of the reference set.
const CLIP: Duration = Duration::from_secs(2);

/// Alice calls bob directly on a fresh harness named `name`; the call's
/// parties.
async fn parties(name: &str) -> (Harness, Agent, Agent) {
    let h = Harness::new(name);
    let alice = h.agent_auto("alice").await;
    let bob = h.agent_auto("bob").await;
    (h, alice, bob)
}

/// Whether the run's recording opened its media channel.
fn media_opened(h: &Harness) -> bool {
    h.recorder().opened::<MediaEvent>(MEDIA_TAG).is_some()
}

#[tokio::test(start_paused = true)]
async fn a_call_with_media_carries_each_partys_clip_to_the_other_and_meets_the_rules() {
    let (h, alice, bob) = parties("media-call-direct").await;
    let mut dialog = Call::new(&alice, &bob, bob.addr()).with_media().establish().await;
    callflow::hangup(&mut dialog, &bob).await;
    assert_eq!(alice.media().clip(), ClipName::Alice);
    assert_eq!(bob.media().clip(), ClipName::Bob);
    let heard = (alice.media().heard(), bob.media().heard());
    assert_eq!(heard.0.sources, vec![bob.media().addr()], "alice hears bob's bind only");
    assert_eq!(heard.1.sources, vec![alice.media().addr()], "bob hears alice's bind only");
    let report = h.finish().await;
    assert_eq!(report.streams(&Default::default()).len(), 2, "one stream each way");
    assert!(report.media_forwarding().is_empty(), "no element between the parties");
    assert_eq!(gating(&report), 0, "{:?}", report.media_findings());
}

/// The media findings of `report` that gate.
fn gating(report: &RunReport) -> usize {
    report.media_findings().iter().filter(|f| f.gates()).count()
}

#[tokio::test(start_paused = true)]
async fn a_call_that_asks_for_no_media_opens_no_media_channel_and_one_with_media_does() {
    let (h, alice, bob) = parties("media-call-none").await;
    let mut dialog = callflow::establish(&alice, &bob, bob.addr()).await;
    callflow::hangup(&mut dialog, &bob).await;
    assert!(!media_opened(&h), "a call that asks for no media records none");
    let report = h.finish().await;
    assert!(report.media().is_empty());
    let lanes = report.scenario().lanes;
    assert!(lanes.iter().flat_map(|l| &l.names).all(|n| !n.ends_with("-media")), "{lanes:?}");

    let (h, alice, bob) = parties("media-call-some").await;
    let mut dialog = Call::new(&alice, &bob, bob.addr()).with_media().establish().await;
    callflow::hangup(&mut dialog, &bob).await;
    assert!(media_opened(&h), "a call with media records it");
    let report = h.finish().await;
    assert!(!report.media().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_party_that_says_the_wrong_clip_fails_the_run_on_what_its_listener_heard() {
    let failed = expect_failure(async {
        let (h, alice, bob) = parties("media-call-wrong-clip").await;
        let mut dialog = Call::new(&alice, &bob, bob.addr()).with_media().establish().await;
        bob.media().say_clip(ClipName::Charlie);
        h.advance(CLIP).await;
        callflow::hangup(&mut dialog, &bob).await;
        h.finish().await;
    })
    .await;
    assert!(failed.digest().contains("the listener judgement failed"), "{}", failed.panic);
    assert!(failed.panic.contains("alice heard charlie's clip"), "{}", failed.panic);
    assert!(!failed.panic.contains("bob heard"), "{}", failed.panic);
}

#[tokio::test(start_paused = true)]
async fn a_wrapper_closing_on_the_media_gate_meets_the_listener_judgement() {
    let (h, alice, bob) = parties("media-call-wrong-clip-gate").await;
    let mut dialog = Call::new(&alice, &bob, bob.addr()).with_media().establish().await;
    bob.media().say_clip(ClipName::Charlie);
    h.advance(CLIP).await;
    callflow::hangup(&mut dialog, &bob).await;
    let failure = h.media_gate_failure().expect("the judgement fails the run");
    assert!(failure.contains("alice heard charlie's clip"), "{failure}");
    expect_failure(async { drop(h.finish().await) }).await;
}

#[tokio::test(start_paused = true)]
async fn a_run_dropped_without_finish_meets_the_listener_judgement() {
    let failed = expect_failure(async {
        let (h, alice, bob) = parties("media-call-wrong-clip-dropped").await;
        let mut dialog = Call::new(&alice, &bob, bob.addr()).with_media().establish().await;
        bob.media().say_clip(ClipName::Charlie);
        h.advance(CLIP).await;
        callflow::hangup(&mut dialog, &bob).await;
        drop(h);
    })
    .await;
    assert!(failed.digest().contains("the listener judgement failed"), "{}", failed.panic);
    assert!(failed.panic.contains("alice heard charlie's clip"), "{}", failed.panic);
}

/// A call that ends `finish_collecting`'s run: its listener judgement among
/// the gating findings returned.
async fn collected(name: &str, bob_says: ClipName) -> Vec<sip_net_testkit::RfcFinding> {
    let (h, alice, bob) = parties(name).await;
    let mut dialog = Call::new(&alice, &bob, bob.addr()).with_media().establish().await;
    bob.media().say_clip(bob_says);
    h.advance(CLIP).await;
    callflow::hangup(&mut dialog, &bob).await;
    h.finish_collecting().await.1
}

#[tokio::test(start_paused = true)]
async fn the_collecting_finish_returns_a_listener_that_heard_the_wrong_clip_as_a_gating_finding() {
    let right = collected("media-call-collected", ClipName::Bob).await;
    assert!(right.is_empty(), "{right:?}");
    let wrong = collected("media-call-collected-wrong-clip", ClipName::Charlie).await;
    let found: Vec<(&str, &str, bool)> =
        wrong.iter().map(|f| (f.rule.as_str(), f.lane.as_str(), f.advisory)).collect();
    assert_eq!(found, [("listener-heard", "alice-media", false)], "{wrong:?}");
    assert!(wrong[0].detail.contains("alice heard charlie's clip"), "{wrong:?}");
    assert_eq!(wrong[0].counterpart.as_deref(), Some("bob-media"));
}

#[tokio::test(start_paused = true)]
async fn a_second_call_between_the_same_parties_is_heard_and_judged_on_its_own() {
    let (h, alice, bob) = parties("media-call-twice").await;
    let mut first = Call::new(&alice, &bob, bob.addr()).with_media().establish().await;
    callflow::hangup(&mut first, &bob).await;
    let heard = (alice.media().heard().packets, bob.media().heard().packets);
    let mut second = Call::new(&alice, &bob, bob.addr()).with_media().establish().await;
    callflow::hangup(&mut second, &bob).await;
    let clip = 100;
    assert!(alice.media().heard().packets >= heard.0 + clip, "alice heard bob again");
    assert!(bob.media().heard().packets >= heard.1 + clip, "bob heard alice again");
    assert_eq!(bob.media().heard().streams.len(), 2, "alice's second call is a new source");
    h.finish().await;
}

#[tokio::test(start_paused = true)]
async fn the_second_of_two_calls_is_judged_on_what_was_heard_in_it() {
    let failed = expect_failure(async {
        let (h, alice, bob) = parties("media-call-twice-wrong").await;
        let mut first = Call::new(&alice, &bob, bob.addr()).with_media().establish().await;
        callflow::hangup(&mut first, &bob).await;
        bob.media().say_clip(ClipName::Charlie);
        let mut second = Call::new(&alice, &bob, bob.addr()).with_media().establish().await;
        callflow::hangup(&mut second, &bob).await;
        h.finish().await;
    })
    .await;
    assert!(failed.panic.contains("alice heard charlie's clip"), "{}", failed.panic);
    assert!(failed.panic.contains("in its call 2"), "{}", failed.panic);
    assert!(!failed.panic.contains("in its call 1"), "{}", failed.panic);
}

#[tokio::test(start_paused = true)]
async fn a_bye_sent_by_hand_stops_its_sender_at_the_send_and_its_taker_at_the_receipt() {
    let (h, alice, bob) = parties("media-call-bye-by-hand").await;
    let mut dialog = Call::new(&alice, &bob, bob.addr()).with_media().establish().await;
    h.advance(CLIP).await;
    let mut bye = dialog.bye().await;
    let mut uas = bob.receive("BYE").await;
    let alice_sent = bob.media().heard().packets;
    uas.respond(200, "OK").await;
    bye.expect(200).await;
    let bob_sent = alice.media().heard().packets;
    h.advance(CLIP).await;
    assert!(bob.media().heard().packets <= alice_sent + 1, "alice stopped at her BYE");
    assert_eq!(alice.media().heard().packets, bob_sent, "bob stopped at its receipt");
    let report = h.finish().await;
    assert_eq!(gating(&report), 0, "{:?}", report.media_findings());
}

#[tokio::test(start_paused = true)]
async fn a_bye_taken_by_any_receive_stops_its_taker_at_the_receipt() {
    let (h, alice, bob) = parties("media-call-bye-taken-by-recv-any").await;
    let mut dialog = Call::new(&alice, &bob, bob.addr()).with_media().establish().await;
    h.advance(CLIP).await;
    let mut bye = dialog.bye().await;
    let Ok(Inbound::Request(mut txn)) = bob.recv_any().await else { panic!("bob took no request") };
    assert_eq!(txn.request().method(), "BYE");
    txn.respond(200, "OK").await;
    bye.expect(200).await;
    let bob_sent = alice.media().heard().packets;
    h.advance(CLIP).await;
    assert_eq!(alice.media().heard().packets, bob_sent, "bob stopped at its receipt");
    let report = h.finish().await;
    assert_eq!(gating(&report), 0, "{:?}", report.media_findings());
}

/// A fabric that refuses the eleventh datagram alice's media sends bob's.
fn refusing_one_toward_bob() -> sip_net_testkit::SendFault {
    let bob: std::net::SocketAddr = "127.0.0.1:16386".parse().unwrap();
    let sent = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    std::sync::Arc::new(move |_, to| {
        let nth = sent.fetch_add(usize::from(to == bob), std::sync::atomic::Ordering::SeqCst);
        (to == bob && nth == 10).then(|| "bob's media unreachable once".into())
    })
}

/// A call with media on a fabric that refuses one of alice's packets,
/// declaring `declared` refused sends on alice.
async fn refused_once(name: &str, declared: Option<u64>) {
    let h = Harness::with_transit_delay_and_send_fault(name, 100, Some(refusing_one_toward_bob()));
    let alice = h.agent_auto("alice").await;
    let bob = h.agent_auto("bob").await;
    let mut dialog = Call::new(&alice, &bob, bob.addr()).with_media().establish().await;
    if let Some(count) = declared {
        alice.media().declare_refused(count);
    }
    callflow::hangup(&mut dialog, &bob).await;
    h.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_refused_send_left_undeclared_fails_the_run() {
    let failed = expect_failure(refused_once("media-call-refused", None)).await;
    assert!(failed.panic.contains("alice-media refused 1, declared 0"), "{}", failed.panic);
}

#[tokio::test(start_paused = true)]
async fn a_refused_send_declared_passes() {
    refused_once("media-call-refused-declared", Some(1)).await;
}

#[tokio::test(start_paused = true)]
async fn a_party_silent_from_the_start_is_heard_as_silence_and_fails_nothing() {
    let (h, alice, bob) = parties("media-call-silent").await;
    bob.media().bind().await;
    bob.media().silence();
    let mut dialog = Call::new(&alice, &bob, bob.addr()).with_media().establish().await;
    h.advance(CLIP).await;
    alice.media().expect_silence();
    bob.media().expect_heard(ClipName::Alice);
    callflow::hangup(&mut dialog, &bob).await;
    assert_eq!(alice.media().heard().packets, 0, "bob sent nothing");
    h.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_hold_silences_the_held_party_and_a_resume_brings_it_back() {
    let (h, alice, bob) = parties("media-call-hold").await;
    let mut dialog = Call::new(&alice, &bob, bob.addr()).with_media().establish().await;
    h.advance(CLIP).await;
    alice.media().expect_heard(ClipName::Bob);
    bob.media().expect_heard(ClipName::Alice);

    callflow::hold(&mut dialog, &bob).await;
    let held = alice.media().heard().packets;
    h.advance(CLIP).await;
    alice.media().expect_silence();
    bob.media().expect_heard(ClipName::Alice);
    assert!(alice.media().heard().packets <= held + 1, "bob stopped at his answer");

    callflow::resume(&mut dialog, &bob).await;
    h.advance(CLIP).await;
    alice.media().expect_heard(ClipName::Bob);
    bob.media().expect_heard(ClipName::Alice);
    callflow::hangup(&mut dialog, &bob).await;
    let report = h.finish().await;
    assert_eq!(gating(&report), 0, "{:?}", report.media_findings());
}

#[tokio::test(start_paused = true)]
async fn a_hold_driven_verb_by_verb_meets_the_rules() {
    let (h, alice, bob) = parties("media-call-hold-by-hand").await;
    let mut dialog = Call::new(&alice, &bob, bob.addr()).with_media().establish().await;
    h.advance(CLIP).await;
    alice.media().hold();
    let offer = alice.media().offer();
    let mut reinvite = dialog.reinvite(Some(&offer)).await;
    let mut uas = bob.receive("INVITE").await;
    bob.media().take_offer(uas.request());
    let answer = bob.media().answer();
    uas.respond(200, "OK").with_sdp(&answer).await;
    bob.media().answered();
    let ok = reinvite.expect(200).await;
    alice.media().take_answer(&ok);
    dialog.ack(None).await;
    bob.receive("ACK").await;
    let held = alice.media().heard().packets;
    h.advance(CLIP).await;
    assert_eq!(alice.media().heard().packets, held, "bob stopped at his answer");
    callflow::hangup(&mut dialog, &bob).await;
    let report = h.finish().await;
    assert_eq!(gating(&report), 0, "{:?}", report.media_findings());
}

#[tokio::test(start_paused = true)]
async fn a_telephone_event_is_heard_and_the_clip_goes_on_after_it() {
    let (h, alice, bob) = parties("media-call-event").await;
    let mut dialog = Call::new(&alice, &bob, bob.addr()).with_media().establish().await;
    h.advance(CLIP / 2).await;
    alice.media().event(5, Duration::from_millis(100));
    h.advance(CLIP / 2).await;
    bob.media().expect_event(5);
    h.advance(CLIP).await;
    bob.media().expect_heard(ClipName::Alice);
    callflow::hangup(&mut dialog, &bob).await;
    h.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_restarted_stream_takes_a_new_source_and_is_heard_on() {
    let (h, alice, bob) = parties("media-call-restart").await;
    let mut dialog = Call::new(&alice, &bob, bob.addr()).with_media().establish().await;
    h.advance(CLIP).await;
    alice.media().restart();
    h.advance(CLIP).await;
    bob.media().expect_heard(ClipName::Alice);
    callflow::hangup(&mut dialog, &bob).await;
    let streams = bob.media().heard().streams;
    assert_eq!(streams.len(), 2, "two sources from alice: {streams:?}");
    h.finish().await;
}

#[tokio::test]
async fn an_agents_media_on_a_clock_that_is_not_paused_is_refused_at_its_bind() {
    let failed = expect_failure(async {
        let (_h, alice, _bob) = parties("media-call-real-clock").await;
        alice.media().bind().await;
    })
    .await;
    let refused = "alice binds media on a clock that is not paused";
    assert!(failed.panic.contains(refused), "{}", failed.panic);
}

#[tokio::test]
async fn the_media_variant_on_a_clock_that_is_not_paused_is_refused_before_its_invite() {
    let failed = expect_failure(async {
        let (h, alice, bob) = parties("media-call-variant-real-clock").await;
        let _ = Call::new(&alice, &bob, bob.addr()).with_media().establish().await;
        drop(h);
    })
    .await;
    let refused = "alice binds media on a clock that is not paused";
    assert!(failed.panic.contains(refused), "{}", failed.panic);
}

#[tokio::test(start_paused = true)]
async fn a_fourth_agent_that_binds_media_is_refused_with_the_runs_three_voices() {
    let failed = expect_failure(async {
        let h = Harness::new("media-call-fourth-voice");
        for name in ["alice", "bob", "charlie", "dave"] {
            h.agent_auto(name).await.media().bind().await;
        }
    })
    .await;
    let limit = "dave binds media past the run's 3 voices: each voice says a reference clip";
    assert!(failed.panic.contains(limit), "{}", failed.panic);
}
