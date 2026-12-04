//! The listener judgement of a call with media bites: a party the test let
//! speak and that the descriptions in force never let send, a speaker cut
//! short, another clip heard for part of a call, a call too short to judge,
//! a speaker past what its listener's player keeps; and it does not bite a
//! call held from its first offer.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use media_harness::ClipName;
use scenario_harness::callflow::{self, Call};
use scenario_harness::{expect_failure, Agent, Dialog, FailedRun, Harness};
use sip_net_testkit::{Fate, SendFate};

/// One clip of the reference set.
const CLIP: Duration = Duration::from_secs(2);

/// Alice's and bob's media binds, in the order the media variant binds them.
const ALICE_MEDIA: &str = "127.0.0.1:16384";
const BOB_MEDIA: &str = "127.0.0.1:16386";

async fn parties(h: &Harness) -> (Agent, Agent) {
    (h.agent_auto("alice").await, h.agent_auto("bob").await)
}

/// Alice offers her media with `from` replaced by `to` on its way to bob, as
/// an element that rewrites descriptions relays it; both answer as the
/// descriptions they took say, talk for a clip and hang up.
async fn rewritten_offer(name: &str, from: &'static str, to: &'static str) -> FailedRun {
    expect_failure(async move {
        let h = Harness::new(name);
        let (alice, bob) = parties(&h).await;
        alice.media().bind().await;
        bob.media().bind().await;
        let offer = alice.media().offer().replace(from, to);
        let mut call = alice.invite(&bob).with_sdp(&offer).through(bob.addr()).send().await;
        let mut uas = bob.receive("INVITE").await;
        bob.media().take_offer(uas.request());
        let answer = bob.media().answer();
        uas.respond(200, "OK").with_sdp(&answer).await;
        bob.media().answered();
        let ok = call.expect(200).await;
        alice.media().take_answer(&ok);
        let mut dialog = call.ack().await;
        bob.receive("ACK").await;
        alice.media().hears(&bob);
        bob.media().hears(&alice);
        h.advance(CLIP).await;
        callflow::hangup(&mut dialog, &bob).await;
        h.finish().await;
    })
    .await
}

#[tokio::test(start_paused = true)]
async fn an_offer_relayed_inactive_fails_each_party_the_descriptions_kept_silent() {
    let failed = rewritten_offer("media-judged-inactive", "a=sendrecv", "a=inactive").await;
    let bob = "bob sent nothing in its call 1, though the test let it speak: \
               the description it took from alice states a=inactive";
    assert!(failed.panic.contains(bob), "{}", failed.panic);
    let alice = "alice sent nothing in its call 1, though the test let it speak: \
                 the description it took from bob states a=inactive";
    assert!(failed.panic.contains(alice), "{}", failed.panic);
}

#[tokio::test(start_paused = true)]
async fn an_offer_relayed_send_only_fails_the_party_it_kept_silent() {
    let failed = rewritten_offer("media-judged-sendonly", "a=sendrecv", "a=sendonly").await;
    let bob = "bob sent nothing in its call 1, though the test let it speak: \
               the description it took from alice states a=sendonly";
    assert!(failed.panic.contains(bob), "{}", failed.panic);
    assert!(!failed.panic.contains("alice sent nothing"), "{}", failed.panic);
}

/// The media variant's handshake returns once bob took the ACK, 200 ms
/// after its answer.
const ANSWER_TO_ACK: Duration = Duration::from_millis(200);

#[tokio::test(start_paused = true)]
async fn a_party_silent_through_its_first_call_and_speaking_in_its_second_is_judged_per_call() {
    let h = Harness::new("media-judged-silent-then-speaking");
    let (alice, bob) = parties(&h).await;
    bob.media().bind().await;
    bob.media().silence();
    let mut first = Call::new(&alice, &bob, bob.addr()).with_media().establish().await;
    h.advance(CLIP).await;
    callflow::hangup(&mut first, &bob).await;
    bob.media().say();
    let mut second = Call::new(&alice, &bob, bob.addr()).with_media().establish().await;
    callflow::hangup(&mut second, &bob).await;
    h.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_party_the_descriptions_kept_silent_fails_its_call_whatever_the_test_says_later() {
    let failed = expect_failure(async {
        let h = Harness::new("media-judged-inactive-then-silenced");
        let (alice, bob) = parties(&h).await;
        alice.media().bind().await;
        bob.media().bind().await;
        let offer = alice.media().offer().replace("a=sendrecv", "a=sendonly");
        let mut call = alice.invite(&bob).with_sdp(&offer).through(bob.addr()).send().await;
        let mut uas = bob.receive("INVITE").await;
        bob.media().take_offer(uas.request());
        let answer = bob.media().answer();
        uas.respond(200, "OK").with_sdp(&answer).await;
        bob.media().answered();
        let ok = call.expect(200).await;
        alice.media().take_answer(&ok);
        let mut dialog = call.ack().await;
        bob.receive("ACK").await;
        alice.media().hears(&bob);
        bob.media().hears(&alice);
        h.advance(CLIP).await;
        callflow::hangup(&mut dialog, &bob).await;
        bob.media().silence();
        h.finish().await;
    })
    .await;
    assert!(failed.panic.contains("bob sent nothing in its call 1"), "{}", failed.panic);
}

/// Both talk for `before`; then alice re-offers her stream send-receive and
/// it reaches bob send-only, as an element that rewrites directions relays
/// it; bob answers receive-only as the RFC asks (RFC 3264 §6.1) and is
/// silent the 7 s left, the test never having silenced him.
async fn closed_mid_call(name: &'static str, before: Duration) -> FailedRun {
    expect_failure(async move {
        let h = Harness::new(name);
        let (alice, bob) = parties(&h).await;
        let mut dialog = Call::new(&alice, &bob, bob.addr()).with_media().establish().await;
        h.advance(before).await;
        let offer = alice.media().offer();
        let rewritten = offer.replace("a=sendrecv", "a=sendonly").replace(" 1 IN IP4", " 2 IN IP4");
        let mut reinvite = dialog.reinvite(Some(&rewritten)).await;
        let mut uas = bob.receive("INVITE").await;
        bob.media().take_offer(uas.request());
        let answer = bob.media().answer();
        uas.respond(200, "OK").with_sdp(&answer).await;
        bob.media().answered();
        let ok = reinvite.expect(200).await;
        alice.media().take_answer(&ok);
        dialog.ack(None).await;
        bob.receive("ACK").await;
        h.advance(Duration::from_secs(7)).await;
        callflow::hangup(&mut dialog, &bob).await;
        h.finish().await;
    })
    .await
}

#[tokio::test(start_paused = true)]
async fn a_speaker_the_descriptions_silence_mid_call_costs_its_listener_the_time_closed() {
    let failed = closed_mid_call("media-judged-closed-mid-call", Duration::from_secs(3)).await;
    let closed = "the description bob took from alice states a=sendonly";
    assert!(failed.panic.contains(closed), "{}", failed.panic);
    assert!(failed.panic.contains("alice heard bob's clip in its call 1: "), "{}", failed.panic);
    assert!(!failed.panic.contains("bob heard"), "{}", failed.panic);
}

/// Bob said his clip for 1 s before the descriptions closed him: what he
/// owed is long enough to judge, and the time closed is what alice lost.
#[tokio::test(start_paused = true)]
async fn a_speaker_closed_1_s_in_is_judged_on_what_it_owed_not_too_short() {
    let failed = closed_mid_call("media-judged-closed-1-s-in", Duration::from_secs(1)).await;
    let closed = "closed though the test let it speak: \
                  the description bob took from alice states a=sendonly";
    assert!(failed.panic.contains(closed), "{}", failed.panic);
    assert!(!failed.panic.contains("too short"), "{}", failed.panic);
}

/// Alice holds the call and resumes it; then her re-offer reaches bob
/// send-only, rewritten on the path: the hold the test asked for owes
/// nothing, the close after it is charged.
#[tokio::test(start_paused = true)]
async fn a_close_after_a_hold_and_its_resume_is_charged() {
    let failed = expect_failure(async {
        let h = Harness::new("media-judged-closed-after-a-hold");
        let (alice, bob) = parties(&h).await;
        let mut dialog = Call::new(&alice, &bob, bob.addr()).with_media().establish().await;
        h.advance(CLIP).await;
        callflow::hold(&mut dialog, &bob).await;
        h.advance(CLIP).await;
        callflow::resume(&mut dialog, &bob).await;
        h.advance(CLIP).await;
        let offer = alice.media().offer().replace("a=sendrecv", "a=sendonly");
        let rewritten = offer.replace(" 3 IN IP4", " 4 IN IP4");
        let mut reinvite = dialog.reinvite(Some(&rewritten)).await;
        let mut uas = bob.receive("INVITE").await;
        bob.media().take_offer(uas.request());
        let answer = bob.media().answer();
        uas.respond(200, "OK").with_sdp(&answer).await;
        bob.media().answered();
        let ok = reinvite.expect(200).await;
        alice.media().take_answer(&ok);
        dialog.ack(None).await;
        bob.receive("ACK").await;
        h.advance(CLIP + CLIP).await;
        callflow::hangup(&mut dialog, &bob).await;
        h.finish().await;
    })
    .await;
    let closed = "closed though the test let it speak: \
                  the description bob took from alice states a=sendonly";
    assert!(failed.panic.contains(closed), "{}", failed.panic);
}

/// The offer reaches bob send-only, so he never sends; the test silences
/// him and lets him speak again inside the call: what it let him say, the
/// descriptions kept silent.
#[tokio::test(start_paused = true)]
async fn a_speaker_silenced_and_let_speak_again_owes_what_the_descriptions_then_closed() {
    let failed = expect_failure(async {
        let h = Harness::new("media-judged-silenced-then-closed");
        let (alice, bob) = parties(&h).await;
        alice.media().bind().await;
        bob.media().bind().await;
        let offer = alice.media().offer().replace("a=sendrecv", "a=sendonly");
        let mut call = alice.invite(&bob).with_sdp(&offer).through(bob.addr()).send().await;
        let mut uas = bob.receive("INVITE").await;
        bob.media().take_offer(uas.request());
        let answer = bob.media().answer();
        uas.respond(200, "OK").with_sdp(&answer).await;
        bob.media().answered();
        let ok = call.expect(200).await;
        alice.media().take_answer(&ok);
        let mut dialog = call.ack().await;
        bob.receive("ACK").await;
        alice.media().hears(&bob);
        bob.media().hears(&alice);
        bob.media().silence();
        h.advance(Duration::from_secs(1)).await;
        bob.media().say();
        h.advance(CLIP + CLIP).await;
        callflow::hangup(&mut dialog, &bob).await;
        h.finish().await;
    })
    .await;
    let closed = "the description it took from alice states a=sendonly";
    assert!(failed.panic.contains("bob sent nothing in its call 1"), "{}", failed.panic);
    assert!(failed.panic.contains(closed), "{}", failed.panic);
}

/// Bob's frames leave at his answer and each 20 ms after; the one due 300
/// ms in leaves before the test silences him in that instant: 16 frames,
/// 320 ms said.
#[tokio::test(start_paused = true)]
async fn a_speaker_silenced_300_ms_into_a_10_s_call_is_too_short_to_judge() {
    let failed = expect_failure(async {
        let h = Harness::new("media-judged-cut-by-the-test");
        let (alice, bob) = parties(&h).await;
        let mut dialog = Call::new(&alice, &bob, bob.addr()).with_media().establish().await;
        h.advance(Duration::from_millis(300) - ANSWER_TO_ACK).await;
        bob.media().silence();
        h.advance(Duration::from_secs(10)).await;
        callflow::hangup(&mut dialog, &bob).await;
        h.finish().await;
    })
    .await;
    let too_short = "alice's call 1 is too short to judge: bob said its clip for 320 ms";
    assert!(failed.panic.contains(too_short), "{}", failed.panic);
    assert!(!failed.panic.contains("bob's call 1"), "{}", failed.panic);
}

/// A fabric that loses every media datagram bob sends alice after the
/// first `kept`.
fn cutting_bob_after(kept: usize) -> SendFate {
    let (bob, alice): (SocketAddr, SocketAddr) =
        (BOB_MEDIA.parse().unwrap(), ALICE_MEDIA.parse().unwrap());
    let sent = Arc::new(AtomicUsize::new(0));
    Arc::new(move |from, to, _| {
        let toward_alice = from == bob && to == alice;
        let nth = sent.fetch_add(usize::from(toward_alice), Ordering::SeqCst);
        if toward_alice && nth >= kept {
            Fate::Lose
        } else {
            Fate::Deliver
        }
    })
}

#[tokio::test(start_paused = true)]
async fn a_speaker_the_network_cuts_300_ms_into_a_10_s_call_fails_its_listener() {
    let failed = expect_failure(async {
        let h = Harness::with_transit_delay_and_send_fate(
            "media-judged-cut-by-the-network",
            100,
            cutting_bob_after(15),
        );
        let (alice, bob) = parties(&h).await;
        let mut dialog = Call::new(&alice, &bob, bob.addr()).with_media().establish().await;
        h.advance(Duration::from_secs(10)).await;
        callflow::hangup(&mut dialog, &bob).await;
        h.finish().await;
    })
    .await;
    let cut = "alice heard bob's clip in its call 1: 9820 ms lost of the 10120 ms bob said in \
               time to be heard (9820 ms never heard, 0 ms heard silent or unclear); cut at the \
               start 0 ms, lost in the middle 9820 ms (97.0 % of what it owed), longest silence \
               9820 ms, longest silence past the 500 ms the measure accepts; 97.0 % of what it \
               owed lost in the middle, past the 5.0 % the measure accepts";
    assert!(failed.panic.contains(cut), "{}", failed.panic);
    assert!(!failed.panic.contains("bob heard"), "{}", failed.panic);
}

#[tokio::test(start_paused = true)]
async fn another_clip_said_for_the_last_2_s_of_10_fails_the_listener() {
    let failed = expect_failure(async {
        let h = Harness::new("media-judged-wrong-tail");
        let (alice, bob) = parties(&h).await;
        let mut dialog = Call::new(&alice, &bob, bob.addr()).with_media().establish().await;
        h.advance(Duration::from_secs(8)).await;
        bob.media().say_clip(ClipName::Charlie);
        h.advance(CLIP).await;
        callflow::hangup(&mut dialog, &bob).await;
        h.finish().await;
    })
    .await;
    assert!(failed.panic.contains("alice heard charlie's clip in"), "{}", failed.panic);
    assert!(failed.panic.contains("not bob's own clip (bob)"), "{}", failed.panic);
    assert!(!failed.panic.contains("bob heard"), "{}", failed.panic);
}

/// An element that loops alice's media back to her, as a relay that pairs
/// a side with itself would: she hears her own clip, not bob's.
#[tokio::test(start_paused = true)]
async fn a_listener_that_hears_its_own_clip_fails_at_once() {
    let failed = expect_failure(async {
        let h = Harness::new("media-judged-own-clip");
        let (alice, bob) = parties(&h).await;
        let mut dialog = Call::new(&alice, &bob, bob.addr()).with_media().establish().await;
        bob.media().say_clip(ClipName::Alice);
        h.advance(Duration::from_secs(4)).await;
        callflow::hangup(&mut dialog, &bob).await;
        h.finish().await;
    })
    .await;
    assert!(failed.panic.contains("alice heard its own clip in "), "{}", failed.panic);
    assert!(failed.panic.contains("not bob's own clip (bob)"), "{}", failed.panic);
}

#[tokio::test(start_paused = true)]
async fn a_bye_by_hand_straight_after_the_answer_is_too_short_to_judge() {
    let failed = expect_failure(async {
        let h = Harness::new("media-judged-early-bye");
        let (alice, bob) = parties(&h).await;
        let mut dialog = Call::new(&alice, &bob, bob.addr()).with_media().establish().await;
        let mut bye = dialog.bye().await;
        bob.receive("BYE").await.respond(200, "OK").await;
        bye.expect(200).await;
        h.finish().await;
    })
    .await;
    assert!(failed.panic.contains("alice's call 1 is too short to judge"), "{}", failed.panic);
    assert!(failed.panic.contains("bob's call 1 is too short to judge"), "{}", failed.panic);
}

#[tokio::test(start_paused = true)]
async fn a_call_too_short_to_judge_passes_once_its_parties_expect_no_judgement() {
    let h = Harness::new("media-judged-early-bye-unjudged");
    let (alice, bob) = parties(&h).await;
    let mut dialog = Call::new(&alice, &bob, bob.addr()).with_media().establish().await;
    alice.media().expect_no_judgement();
    bob.media().expect_no_judgement();
    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    assert!(alice.media().heard().packets > 0, "bob's media reached alice");
    h.finish().await;
}

/// Alice holds the call from her first offer (RFC 3264 §8.4): bob answers
/// receive-only and owes her nothing from her offer on, the transits before
/// each takes the exchange included; she says her clip and he hears all of
/// it.
#[tokio::test(start_paused = true)]
async fn a_call_held_from_its_first_offer_passes() {
    let h = Harness::new("media-judged-held-from-the-offer");
    let (alice, bob) = parties(&h).await;
    alice.media().bind().await;
    bob.media().bind().await;
    alice.media().hold();
    let offer = alice.media().offer();
    let mut call = alice.invite(&bob).with_sdp(&offer).through(bob.addr()).send().await;
    let mut uas = bob.receive("INVITE").await;
    bob.media().take_offer(uas.request());
    let answer = bob.media().answer();
    uas.respond(200, "OK").with_sdp(&answer).await;
    bob.media().answered();
    let ok = call.expect(200).await;
    alice.media().take_answer(&ok);
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    alice.media().hears(&bob);
    bob.media().hears(&alice);
    h.advance(CLIP + CLIP).await;
    callflow::hangup(&mut dialog, &bob).await;
    let report = h.finish().await;
    assert_eq!(alice.media().heard().packets, 0, "bob never sends");
    let judged: Vec<(&str, &str)> = report
        .rfc_findings()
        .iter()
        .filter(|f| f.rule.starts_with("listener-"))
        .map(|f| (f.lane.as_str(), f.detail.as_str()))
        .collect();
    assert_eq!(judged.len(), 1, "bob alone is judged: {judged:?}");
    let (lane, figure) = judged[0];
    assert_eq!(lane, "bob-media", "{judged:?}");
    assert!(figure.starts_with("bob heard alice's clip in its call 1: 0 ms lost"), "{figure}");
}

/// Alice restarts her stream 16 times (RFC 3550 §8), so her 17th SSRC is
/// past the 16 sources bob's player keeps, then says charlie's clip on it:
/// his player decodes none of it, and his judgement fails naming the limit
/// rather than reading what it never decoded as heard.
#[tokio::test(start_paused = true)]
async fn a_speaker_past_the_sources_its_listeners_player_keeps_fails_naming_the_limit() {
    let failed = expect_failure(async {
        let h = Harness::new("media-judged-past-the-sources");
        let (alice, bob) = parties(&h).await;
        let mut dialog = Call::new(&alice, &bob, bob.addr()).with_media().establish().await;
        h.advance(CLIP).await;
        for _ in 0..16 {
            h.advance(Duration::from_millis(100)).await;
            alice.media().restart();
        }
        h.advance(Duration::from_millis(100)).await;
        alice.media().say_clip(ClipName::Charlie);
        h.advance(CLIP + CLIP).await;
        callflow::hangup(&mut dialog, &bob).await;
        h.finish().await;
    })
    .await;
    let limit = "bob cannot be judged in its call 1: its player refused";
    assert!(failed.panic.contains(limit), "{}", failed.panic);
    assert!(failed.panic.contains("past the 16 sources it keeps"), "{}", failed.panic);
    assert!(!failed.panic.contains("bob heard alice's clip"), "{}", failed.panic);
}

/// Alice's re-offer reaches bob as `offer` and the exchange completes as
/// the RFC puts it in force for each (RFC 3264 §8).
async fn reoffered(dialog: &mut Dialog, alice: &Agent, bob: &Agent, offer: &str) {
    let mut reinvite = dialog.reinvite(Some(offer)).await;
    let mut uas = bob.receive("INVITE").await;
    bob.media().take_offer(uas.request());
    let answer = bob.media().answer();
    uas.respond(200, "OK").with_sdp(&answer).await;
    bob.media().answered();
    let ok = reinvite.expect(200).await;
    alice.media().take_answer(&ok);
    dialog.ack(None).await;
    bob.receive("ACK").await;
}

/// A fabric that loses every media datagram bob sends alice while `losing`
/// holds.
fn losing_bob_while(losing: Arc<AtomicBool>) -> SendFate {
    let (bob, alice): (SocketAddr, SocketAddr) =
        (BOB_MEDIA.parse().unwrap(), ALICE_MEDIA.parse().unwrap());
    Arc::new(move |from, to, _| {
        if from == bob && to == alice && losing.load(Ordering::SeqCst) {
            Fate::Lose
        } else {
            Fate::Deliver
        }
    })
}

/// Both talk for `before`; the fabric loses what bob sends alice for
/// `lost`; then alice's re-offer reaches bob send-only, rewritten on the
/// path, the fabric losing nothing more, and he is closed for `closed`;
/// her next re-offer reaches him send-receive, and he talks `after` more.
/// One hole in what alice heard of bob, its two causes adjoining. The
/// failure of the run.
async fn hole(name: &'static str, [before, lost, closed, after]: [Duration; 4]) -> FailedRun {
    expect_failure(async move {
        let losing = Arc::new(AtomicBool::new(false));
        let h =
            Harness::with_transit_delay_and_send_fate(name, 1, losing_bob_while(losing.clone()));
        let (alice, bob) = parties(&h).await;
        let mut dialog = Call::new(&alice, &bob, bob.addr()).with_media().establish().await;
        h.advance(before).await;
        losing.store(true, Ordering::SeqCst);
        h.advance(lost).await;
        let offer = alice.media().offer();
        let closing = offer.replace("a=sendrecv", "a=sendonly").replace(" 1 IN IP4", " 2 IN IP4");
        reoffered(&mut dialog, &alice, &bob, &closing).await;
        losing.store(false, Ordering::SeqCst);
        h.advance(closed).await;
        let reopening = alice.media().offer().replace(" 1 IN IP4", " 3 IN IP4");
        reoffered(&mut dialog, &alice, &bob, &reopening).await;
        h.advance(after).await;
        callflow::hangup(&mut dialog, &bob).await;
        h.finish().await;
    })
    .await
}

/// The text of alice's judgement in `failed`, from its figure to its end.
fn alices(failed: &FailedRun) -> &str {
    let from = failed.panic.find("alice heard bob's clip in its call 1: ");
    from.and_then(|from| failed.panic.get(from..)).unwrap_or(&failed.panic)
}

/// Bob closed 2 s in the middle of a minute: under 5 % of what he owed,
/// but one silence of 2 s, past the 500 ms the measure accepts.
#[tokio::test(start_paused = true)]
async fn a_speaker_closed_2_s_in_the_middle_of_a_minute_fails_by_its_longest_silence() {
    let [s, zero] = [Duration::from_secs(1), Duration::ZERO];
    let failed = hole("media-judged-closed-2-s-of-60", [s * 40, zero, s * 2, s * 18]).await;
    let longest = "longest silence past the 500 ms the measure accepts";
    assert!(alices(&failed).contains(longest), "{}", failed.panic);
    assert!(!alices(&failed).contains("% the measure accepts"), "{}", failed.panic);
}

/// Bob closed 1 s in the middle of 30 s: one silence past 500 ms.
#[tokio::test(start_paused = true)]
async fn a_speaker_closed_1_s_in_the_middle_of_30_s_fails_by_its_longest_silence() {
    let [s, zero] = [Duration::from_secs(1), Duration::ZERO];
    let failed = hole("media-judged-closed-1-s-of-30", [s * 20, zero, s, s * 9]).await;
    let longest = "longest silence past the 500 ms the measure accepts";
    assert!(alices(&failed).contains(longest), "{}", failed.panic);
}

/// 300 ms the fabric lost and 300 ms the descriptions closed bob, the one
/// straight after the other, are one silence of over 600 ms: past the 500
/// ms the measure accepts, though neither cause alone is.
#[tokio::test(start_paused = true)]
async fn a_loss_and_a_closing_that_adjoin_are_one_silence() {
    let (s, ms) = (Duration::from_secs(1), Duration::from_millis(300));
    let failed = hole("media-judged-lost-then-closed", [s * 20, ms, ms, s * 19]).await;
    let longest = "longest silence past the 500 ms the measure accepts";
    assert!(alices(&failed).contains(longest), "{}", failed.panic);
}
