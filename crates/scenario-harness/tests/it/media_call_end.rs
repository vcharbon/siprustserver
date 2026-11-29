//! Where a party's media ends: at the end of its own dialog, named by its
//! Call-ID and both its tags, a BYE of another dialog of the same Call-ID
//! leaving it talking (RFC 3261 §12, §15); and at the non-2xx final of the
//! INVITE that set up an early dialog whose media started before the
//! answer (§13.2.2.3, RFC 3262). A re-INVITE refused with a non-2xx ends
//! nothing: the session stays as it was (§14.1), whichever party sent it;
//! and a BYE a party read before it took its call's answer ends that call.

use std::time::Duration;

use scenario_harness::callflow;
use scenario_harness::{Agent, Dialog, Harness, Party, RunReport};
use sip_message::generators::InDialogMethod;

/// One clip of the reference set.
const CLIP: Duration = Duration::from_secs(2);

/// The caller's first CSeq: its INVITE's.
const C: u32 = Party::Caller.first_cseq();

/// A late 2xx's description: a stream no media is ever sent to.
const LATE_ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\n\
                           t=0 0\r\nm=audio 49180 RTP/AVP 0\r\na=sendrecv\r\n";

/// Bob answers alice's INVITE under the tag `kept` and both talk; a late
/// 200 under the tag `dropped` reaches alice as a second fork's would, and
/// she confirms that dialog and ends it at once (RFC 3261 §13.2.2.4). The
/// BYE names the call's Call-ID and another tag: both parties go on
/// talking until the kept dialog's BYE.
///
/// The two gating findings it pins, `media-address` and `media-lifetime`,
/// are wrong: each dialog is its own session (RFC 3261 §12), but the media
/// rules key one session per Call-ID, so they judge the kept dialog's media
/// against the dropped fork's description and its BYE. The assertion on
/// them is the one to change once the rules key a session by its dialog.
#[tokio::test(start_paused = true)]
async fn the_bye_of_a_dropped_fork_leaves_the_kept_dialogs_media_talking() {
    let h = Harness::new("media-end-dropped-fork");
    let alice = h.agent_auto("alice").await;
    let bob = h.agent_auto("bob").await;
    alice.media().bind().await;
    bob.media().bind().await;
    let mut call = alice.invite(&bob).with_sdp(&alice.media().offer()).send().await;
    let mut uas = bob.receive("INVITE").await;
    bob.media().take_offer(uas.request());
    let answer = bob.media().answer();
    uas.respond(200, "OK").with_sdp(&answer).with_to_tag("kept").send().await;
    bob.media().answered();
    let ok = call.expect(200).await;
    alice.media().take_answer(&ok);
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    alice.media().hears(&bob);
    bob.media().hears(&alice);

    uas.respond(200, "OK").with_sdp(LATE_ANSWER).with_to_tag("dropped").send().await;
    let late = call.expect(200).await;
    let mut fork = call.fork_dialog(&late);
    fork.ack_for(C, None).await;
    bob.receive("ACK").await;
    let mut fork_bye = fork.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    fork_bye.expect(200).await;

    let (alice_heard, bob_heard) = (alice.media().heard().packets, bob.media().heard().packets);
    h.advance(CLIP).await;
    assert!(alice.media().heard().packets > alice_heard + 90, "bob talks on");
    assert!(bob.media().heard().packets > bob_heard + 90, "alice talks on");
    callflow::hangup(&mut dialog, &bob).await;
    let (report, gating) = h.finish_collecting().await;
    let mut rules: Vec<&str> = gating.iter().map(|f| f.rule.as_str()).collect();
    rules.sort_unstable();
    rules.dedup();
    assert_eq!(rules, ["media-address", "media-lifetime"], "{gating:?}");
    let figures: Vec<&str> = report
        .rfc_findings()
        .iter()
        .filter(|f| f.rule == "listener-heard")
        .map(|f| f.detail.as_str())
        .collect();
    assert_eq!(figures.len(), 2, "{figures:?}");
    assert!(figures.iter().all(|f| f.contains(": 0 ms lost of the ")), "{figures:?}");
}

/// Bob answers alice's offer in a reliable 183 and both talk on the early
/// dialog (RFC 3262); alice gives up with a CANCEL, and bob's 487 ends the
/// INVITE and the early dialog: each stops at the 487, bob at its send and
/// alice at its receipt.
#[tokio::test(start_paused = true)]
async fn a_non_2xx_final_ends_the_media_of_an_early_dialog() {
    let h = Harness::new("media-end-early-dialog-cancelled");
    let alice = h.agent_auto("alice").await;
    let bob = h.agent_auto("bob").await;
    alice.media().bind().await;
    bob.media().bind().await;
    let offer = alice.media().offer();
    let mut call =
        alice.invite(&bob).with_sdp(&offer).with_header("Supported", "100rel").send().await;
    let mut uas = bob.receive("INVITE").await;
    bob.media().take_offer(uas.request());
    let answer = bob.media().answer();
    uas.respond_early("e1", 183, "Session Progress").reliable(1).with_sdp(&answer).send().await;
    bob.media().answered();
    let progress = call.expect(183).await;
    alice.media().take_answer(&progress);
    let tag = progress.to().tag().map(str::to_owned).expect("the early dialog's tag");
    let mut prack = call
        .send_request(InDialogMethod::Prack)
        .with_to_tag(&tag)
        .with_rack(&format!("1 {C} INVITE"))
        .send()
        .await;
    bob.receive("PRACK").await.respond(200, "OK").await;
    prack.expect(200).await;
    alice.media().hears(&bob);
    bob.media().hears(&alice);
    h.advance(CLIP + CLIP).await;

    let mut cancel = call.cancel().await;
    bob.receive("CANCEL").await.respond(200, "OK").await;
    cancel.expect(200).await;
    uas.respond(487, "Request Terminated").await;
    call.expect(487).await;
    bob.receive("ACK").await;
    let (alice_heard, bob_heard) = (alice.media().heard().packets, bob.media().heard().packets);
    h.advance(CLIP).await;
    assert!(alice.media().heard().packets <= alice_heard + 5, "bob stopped at his 487");
    assert_eq!(bob.media().heard().packets, bob_heard, "alice stopped at its receipt");
    h.finish().await;
}

/// Alice calls bob with media through the handshake driven by hand, each
/// listening to the other: alice's dialog, and bob's from his INVITE's
/// server transaction.
async fn talking(h: &Harness) -> (Agent, Agent, Dialog, Dialog) {
    let alice = h.agent_auto("alice").await;
    let bob = h.agent_auto("bob").await;
    alice.media().bind().await;
    bob.media().bind().await;
    let mut call = alice.invite(&bob).with_sdp(&alice.media().offer()).send().await;
    let mut uas = bob.receive("INVITE").await;
    bob.media().take_offer(uas.request());
    let answer = bob.media().answer();
    uas.respond(200, "OK").with_sdp(&answer).await;
    bob.media().answered();
    let ok = call.expect(200).await;
    alice.media().take_answer(&ok);
    let dialog = call.ack().await;
    bob.receive("ACK").await;
    alice.media().hears(&bob);
    bob.media().hears(&alice);
    let bob_dialog = uas.dialog();
    (alice, bob, dialog, bob_dialog)
}

/// What `listener` was owed of its speaker, in milliseconds, as its figure
/// in `report` states it; panics unless it lost none of it.
fn owed_losslessly(report: &RunReport, listener: &str) -> u64 {
    let lane = format!("{listener}-media");
    let findings = report.rfc_findings();
    let figure = findings.iter().find(|f| f.rule == "listener-heard" && f.lane == lane);
    let figure = figure.unwrap_or_else(|| panic!("no figure of {listener}: {findings:?}"));
    let owed = figure
        .detail
        .split_once(": 0 ms lost of the ")
        .and_then(|(_, rest)| rest.split_once(" ms").and_then(|(ms, _)| ms.parse().ok()));
    owed.unwrap_or_else(|| panic!("{listener} lost some of it: {}", figure.detail))
}

/// Both talk 2 s; `refuse` has one party re-INVITE the other with its
/// offer and the other refuse it with a 488: the session stays as it was
/// (RFC 3261 §14.1), so both talk 4 s more and each listener is owed the
/// whole call and loses none of it.
async fn refused_reinvite_talks_on(h: Harness, alice_offers: bool) {
    let (alice, bob, mut dialog, mut bob_dialog) = talking(&h).await;
    h.advance(CLIP).await;
    if alice_offers {
        let mut reinvite = dialog.reinvite(Some(&alice.media().offer())).await;
        bob.receive("INVITE").await.respond(488, "Not Acceptable Here").await;
        reinvite.expect(488).await;
    } else {
        let mut reinvite = bob_dialog.reinvite(Some(&bob.media().offer())).await;
        alice.receive("INVITE").await.respond(488, "Not Acceptable Here").await;
        reinvite.expect(488).await;
    }
    let (alice_heard, bob_heard) = (alice.media().heard().packets, bob.media().heard().packets);
    h.advance(CLIP + CLIP).await;
    assert!(bob.media().heard().packets > bob_heard + 190, "alice talks on");
    assert!(alice.media().heard().packets > alice_heard + 190, "bob talks on");
    callflow::hangup(&mut dialog, &bob).await;
    let report = h.finish().await;
    for listener in ["alice", "bob"] {
        let owed = owed_losslessly(&report, listener);
        assert!(owed > 5_900, "{listener} is owed the whole call, {owed} ms");
    }
}

#[tokio::test(start_paused = true)]
async fn a_reinvite_the_callee_refuses_leaves_both_talking() {
    refused_reinvite_talks_on(Harness::new("media-end-callee-refuses-reinvite"), true).await;
}

#[tokio::test(start_paused = true)]
async fn a_reinvite_the_caller_refuses_leaves_both_talking() {
    refused_reinvite_talks_on(Harness::new("media-end-caller-refuses-reinvite"), false).await;
}

/// Alice takes the 200's answer only after her BYE ended the dialog, as a
/// test driving the handshake by hand may: the dialog is over (RFC 3261
/// §15), so the answer starts nothing.
#[tokio::test(start_paused = true)]
async fn an_answer_taken_after_its_dialogs_bye_starts_no_media() {
    let h = Harness::new("media-end-answer-after-the-bye");
    let alice = h.agent_auto("alice").await;
    let bob = h.agent_auto("bob").await;
    alice.media().bind().await;
    bob.media().bind().await;
    let mut call = alice.invite(&bob).with_sdp(&alice.media().offer()).send().await;
    let mut uas = bob.receive("INVITE").await;
    bob.media().take_offer(uas.request());
    let answer = bob.media().answer();
    uas.respond(200, "OK").with_sdp(&answer).await;
    bob.media().answered();
    let ok = call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    alice.media().take_answer(&ok);
    h.advance(CLIP).await;
    assert_eq!(bob.media().heard().packets, 0, "alice never talks");
    h.finish().await;
}
