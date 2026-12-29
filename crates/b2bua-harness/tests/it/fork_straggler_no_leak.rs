//! **PARANOID** — a straggling fork's 2xx leaves nothing behind on our side.
//!
//! RFC 3261 §13.2.2.4: "Multiple 2xx responses may arrive at the UAC for a
//! single INVITE request due to a forking proxy", each distinguished by its
//! To-tag and each a distinct dialog. A single UAS never sends two: §13.3.1.4
//! has it generate ONE 2xx and retransmit THAT response until ACKed. So the
//! straggler here is a second remote UA behind the fork (§13: "multiple 2xx
//! responses ... received from different remote UAs (because the INVITE
//! forked)"), scripted on bob's socket because the wire is all the SUT sees.
//!
//! The B2BUA confirms the winner and releases the straggler as §13.2.2.4 has a
//! UAC do with a dialog it does not want: it ACKs that 2xx, then BYEs that
//! dialog (`release-fork-straggler-2xx`). What this cell asserts is that the
//! release costs our call nothing: the caller keeps the one answer she was
//! given, the hangup BYE addresses the WINNING tag, the CDR is written, and
//! the call record reaps empty.

use std::time::Duration;

use b2bua_harness::{settle_until, B2buaSut};
use call::CdrEventType;
use scenario_harness::{Harness, Party};
use sip_message::generators::InDialogMethod;
use sip_message::header::RSeq;

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n";
const ANSWER_WINNER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20001 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n";
const ANSWER_STRAGGLER: &str = "v=0\r\no=bob 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20002 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n";

const ALICE: &str = "127.0.0.1:6061";
const BOB: &str = "127.0.0.1:6062";
const B2BUA: &str = "127.0.0.1:6063";

const WINNER: &str = "bobfork1";
const STRAGGLER: &str = "bobfork2";

/// Two forks ring, the first answers and the call bridges; the second answers
/// afterwards on the same INVITE CSeq under its own tag. The B2BUA ACKs and BYEs
/// the straggler, and its own call stays exactly as it was — one answer to
/// alice, a hangup BYE on the winner's tag, a CDR, and a reaped record.
#[tokio::test(start_paused = true)]
async fn a_fork_straggler_leaves_our_call_intact_and_reaped() {
    let h = Harness::new("b2bua-fork-straggler-no-leak");
    let alice = h.agent("alice", ALICE).await;
    let bob = h.agent("bob", BOB).await;
    let b2bua = B2buaSut::route_all_to("127.0.0.1", 6062).start(&h, "b2bua", B2BUA).await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;

    // ── two forks ring, so the b-leg holds two early dialogs (§12.1.2) ───────
    uas.respond(180, "Ringing").with_to_tag(WINNER).await;
    call.expect(180).await;
    uas.respond(180, "Ringing").with_to_tag(STRAGGLER).await;
    call.expect(180).await;

    // ── the first fork answers: the b-leg confirms under its tag ─────────────
    uas.adopt_to_tag(WINNER);
    uas.respond(200, "OK").with_sdp(ANSWER_WINNER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    let winner_ack = bob.receive("ACK").await;
    assert_eq!(
        winner_ack.request().to().tag(),
        Some(WINNER),
        "the relayed ACK addresses the dialog that answered",
    );

    // ── the second fork answers late, same INVITE CSeq, its own tag ──────────
    uas.respond(200, "OK").with_to_tag(STRAGGLER).with_sdp(ANSWER_STRAGGLER).await;
    // §13.2.2.4: the UAC ACKs every 2xx, then BYEs the dialog it does not want.
    let straggler_ack = bob.receive("ACK").await;
    assert_eq!(straggler_ack.request().to().tag(), Some(STRAGGLER), "the ACK names the straggler");
    let mut straggler_bye = bob.receive("BYE").await;
    assert_eq!(straggler_bye.request().to().tag(), Some(STRAGGLER), "the BYE ends the straggler");
    straggler_bye.respond(200, "OK").await;
    for _ in 0..5 {
        h.advance(Duration::from_millis(100)).await;
    }
    bob.drain().await;
    assert_eq!(
        datagrams_to_bob_tagged(&h, &b2bua, STRAGGLER),
        2,
        "the straggler's dialog draws its ACK and its BYE, once each",
    );
    assert_eq!(
        alice_finals(&h, &b2bua),
        1,
        "alice keeps the one 200 OK she was given for her INVITE",
    );

    // ── alice hangs up: our b-leg BYE rides the WINNER's tag ─────────────────
    let mut bye = dialog.bye().await;
    let mut b_bye = bob.receive("BYE").await;
    assert_eq!(
        b_bye.request().to().tag(),
        Some(WINNER),
        "the hangup BYE terminates the dialog this call confirmed",
    );
    b_bye.respond(200, "OK").await;
    bye.expect(200).await;

    // ── nothing is left on the platform ──────────────────────────────────────
    settle_until(|| b2bua.is_reaped()).await;
    assert_eq!(b2bua.active_calls(), 0, "no call record survives the hangup");
    b2bua.assert_fully_reaped();

    // ── and the call is accounted for ────────────────────────────────────────
    settle_until(|| !b2bua.cdr_records().is_empty()).await;
    let cdrs = b2bua.cdr_records();
    assert_eq!(cdrs.len(), 1, "one CDR for the one call: {cdrs:?}");
    let kinds: Vec<CdrEventType> = cdrs[0].events.iter().map(|e| e.event_type).collect();
    assert!(kinds.contains(&CdrEventType::Answer), "the CDR records the answer: {kinds:?}");
    assert!(kinds.contains(&CdrEventType::Bye), "the CDR records the hangup: {kinds:?}");

    assert_eq!(
        datagrams_to_bob_tagged(&h, &b2bua, STRAGGLER),
        2,
        "the whole call through, the straggler's dialog drew nothing more",
    );

    alice.drain().await;
    bob.drain().await;
    let _report = h.finish().await;
}

/// A straggler that repeats its 2xx (RFC 3261 §13.3.1.4: its ACK was lost, as
/// far as it knows) draws the SAME ACK again — one ACK per 2xx, re-passed to
/// the transport for every copy (§13.2.2.4) — and no second BYE.
#[tokio::test(start_paused = true)]
async fn a_straggler_repeat_is_re_acked_and_draws_no_second_bye() {
    let h = Harness::new("b2bua-fork-straggler-repeat");
    let alice = h.agent("alice", ALICE).await;
    let bob = h.agent("bob", BOB).await;
    let b2bua = B2buaSut::route_all_to("127.0.0.1", 6062).start(&h, "b2bua", B2BUA).await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(180, "Ringing").with_to_tag(WINNER).await;
    call.expect(180).await;
    uas.adopt_to_tag(WINNER);
    uas.respond(200, "OK").with_sdp(ANSWER_WINNER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;

    uas.respond(200, "OK").with_to_tag(STRAGGLER).with_sdp(ANSWER_STRAGGLER).await;
    let first = bob.receive("ACK").await;
    let mut straggler_bye = bob.receive("BYE").await;
    straggler_bye.respond(200, "OK").await;
    // The straggler repeats its 2xx: the same ACK answers it, and nothing else.
    uas.respond(200, "OK").with_to_tag(STRAGGLER).with_sdp(ANSWER_STRAGGLER).await;
    let again = bob.receive("ACK").await;
    assert_eq!(
        again.request().image(),
        first.request().image(),
        "the repeat draws the same ACK, byte for byte"
    );
    for _ in 0..5 {
        h.advance(Duration::from_millis(100)).await;
    }
    bob.drain().await;
    assert_eq!(
        datagrams_to_bob_tagged(&h, &b2bua, STRAGGLER),
        3,
        "two ACKs and one BYE: the repeat draws no second BYE",
    );

    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    settle_until(|| !b2bua.cdr_records().is_empty()).await;
    assert_eq!(b2bua.cdr_records().len(), 1, "one CDR for the one call");
    alice.drain().await;
    bob.drain().await;
    let _report = h.finish().await;
}

const OFFER_LATE: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20001 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n";
const STRAGGLER_OFFER: &str = "v=0\r\no=bob 2 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20002 RTP/AVP 0 8\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";

/// A call whose winning fork is bridged: alice dialled through the B2BUA with
/// `offer` (or none — a delayed offer), the winner answered with `answer`, and
/// alice ACKed with `ack_answer`. Returns the scene and the straggler's handle.
async fn bridged(
    name: &str,
    ports: (u16, u16, u16),
    offer: Option<&str>,
    answer: &str,
    ack_answer: Option<&str>,
) -> (
    Harness,
    scenario_harness::Agent,
    scenario_harness::Agent,
    B2buaSut,
    scenario_harness::Dialog,
    scenario_harness::ServerTxn,
) {
    let h = Harness::new(name);
    let (a, b, s) = ports;
    let alice = h.agent("alice", &format!("127.0.0.1:{a}")).await;
    let bob = h.agent("bob", &format!("127.0.0.1:{b}")).await;
    let b2bua = B2buaSut::route_all_to("127.0.0.1", b)
        .tune(|c| c.keepalive_interval_sec = 3_600)
        .start(&h, "b2bua", &format!("127.0.0.1:{s}"))
        .await;
    let invite = alice.invite(&bob).through(b2bua.addr);
    let invite = match offer {
        Some(sdp) => invite.with_sdp(sdp),
        None => invite,
    };
    let mut call = invite.send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(180, "Ringing").with_to_tag(WINNER).await;
    call.expect(180).await;
    uas.respond(180, "Ringing").with_to_tag(STRAGGLER).await;
    call.expect(180).await;
    uas.adopt_to_tag(WINNER);
    uas.respond(200, "OK").with_sdp(answer).await;
    call.expect(200).await;
    let dialog = call.ack_with(ack_answer).await;
    bob.receive("ACK").await;
    (h, alice, bob, b2bua, dialog, uas)
}

/// The straggler's BYE is the release of a dialog this call never wanted, so
/// nothing about it reaches the winning dialog: left unanswered past its
/// Timer F (RFC 3261 §17.1.2.2), it times out on its own and the bridged call
/// stays up, to be hung up and reaped as any other.
#[tokio::test(start_paused = true)]
async fn an_unanswered_straggler_bye_leaves_the_winning_call_up() {
    let (h, alice, bob, b2bua, mut dialog, mut uas) = bridged(
        "b2bua-fork-straggler-bye-unanswered",
        (6071, 6072, 6073),
        Some(OFFER),
        ANSWER_WINNER,
        None,
    )
    .await;
    uas.respond(200, "OK").with_to_tag(STRAGGLER).with_sdp(ANSWER_STRAGGLER).await;
    bob.receive("ACK").await;
    let straggler_bye = bob.receive("BYE").await;
    assert_eq!(straggler_bye.request().to().tag(), Some(STRAGGLER));
    // The straggler never answers: the BYE retransmits to Timer F and gives up.
    for _ in 0..40 {
        h.advance(Duration::from_secs(1)).await;
        bob.drain().await;
    }
    assert_eq!(alice.drain().await, 0, "nothing reached alice: her call is untouched");
    assert_eq!(b2bua.active_calls(), 1, "the bridged call survives the straggler's timeout");

    let mut bye = dialog.bye().await;
    let mut b_bye = bob.receive("BYE").await;
    assert_eq!(b_bye.request().to().tag(), Some(WINNER), "the hangup ends the winner");
    b_bye.respond(200, "OK").await;
    bye.expect(200).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    settle_until(|| !b2bua.cdr_records().is_empty()).await;
    let kinds: Vec<CdrEventType> =
        b2bua.cdr_records()[0].events.iter().map(|e| e.event_type).collect();
    assert!(kinds.contains(&CdrEventType::Bye), "the call ends on alice's hangup: {kinds:?}");
    alice.drain().await;
    bob.drain().await;
    let _report = h.finish().await;
}

/// The answer to the straggler's BYE is that release's own: arriving while the
/// winner's BYE still awaits ITS answer, it confirms nothing on the winning
/// leg, which stays open until the winner answers.
#[tokio::test(start_paused = true)]
async fn the_straggler_bye_answer_leaves_the_winners_bye_pending() {
    let (h, alice, bob, b2bua, mut dialog, mut uas) = bridged(
        "b2bua-fork-straggler-bye-crossing",
        (6081, 6082, 6083),
        Some(OFFER),
        ANSWER_WINNER,
        None,
    )
    .await;
    let mut bye = dialog.bye().await;
    let mut winner_bye = bob.receive("BYE").await;
    assert_eq!(winner_bye.request().to().tag(), Some(WINNER));
    uas.respond(200, "OK").with_to_tag(STRAGGLER).with_sdp(ANSWER_STRAGGLER).await;
    bob.receive("ACK").await;
    let mut straggler_bye = bob.receive("BYE").await;
    assert_eq!(straggler_bye.request().to().tag(), Some(STRAGGLER));
    straggler_bye.respond(200, "OK").await;
    h.advance(Duration::from_millis(200)).await;
    assert!(!b2bua.is_reaped(), "the winner's BYE is still unanswered: its leg is not closed");
    winner_bye.respond(200, "OK").await;
    bye.expect(200).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    settle_until(|| !b2bua.cdr_records().is_empty()).await;
    alice.drain().await;
    bob.drain().await;
    let _report = h.finish().await;
}

/// The straggler hangs up as its release reaches it: its own BYE crosses the
/// release BYE (RFC 3261 §15.1.2) on the dialog this call retired. It is
/// answered 200 and nothing of it reaches the winning dialog, which stays up.
#[tokio::test(start_paused = true)]
async fn the_straggler_bye_crossing_its_release_is_answered_200() {
    let (h, alice, bob, b2bua, mut dialog, mut uas) = bridged(
        "b2bua-fork-straggler-crossing-bye",
        (6091, 6092, 6093),
        Some(OFFER),
        ANSWER_WINNER,
        None,
    )
    .await;
    uas.respond(200, "OK").with_to_tag(STRAGGLER).with_sdp(ANSWER_STRAGGLER).await;
    bob.receive("ACK").await;
    let mut release = bob.receive("BYE").await;
    assert_eq!(release.request().to().tag(), Some(STRAGGLER));
    uas.adopt_to_tag(STRAGGLER);
    let mut straggler = uas.dialog();
    straggler.bye().await.expect(200).await;
    release.respond(200, "OK").await;
    h.advance(Duration::from_millis(200)).await;
    assert_eq!(alice.drain().await, 0, "nothing reached alice: her call is untouched");
    assert_eq!(b2bua.active_calls(), 1, "the bridged call survives the straggler's BYE");

    let mut bye = dialog.bye().await;
    let mut b_bye = bob.receive("BYE").await;
    assert_eq!(b_bye.request().to().tag(), Some(WINNER), "the hangup ends the winner");
    b_bye.respond(200, "OK").await;
    bye.expect(200).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    alice.drain().await;
    bob.drain().await;
    let _report = h.finish().await;
}

/// While the release BYE awaits its final the straggler's dialog still
/// exists (RFC 3261 §15.1.2): an INFO it sends there is answered 200 and
/// reaches no one, and the winning call stays up.
#[tokio::test(start_paused = true)]
async fn a_straggler_request_during_its_release_is_answered_200() {
    let (h, alice, bob, b2bua, dialog, mut uas) = bridged(
        "b2bua-fork-straggler-request-during-release",
        (6091, 6092, 6093),
        Some(OFFER),
        ANSWER_WINNER,
        None,
    )
    .await;
    uas.respond(200, "OK").with_to_tag(STRAGGLER).with_sdp(ANSWER_STRAGGLER).await;
    bob.receive("ACK").await;
    let mut release = bob.receive("BYE").await;
    uas.adopt_to_tag(STRAGGLER);
    let mut straggler = uas.dialog();
    straggler.send_request(InDialogMethod::Info).send().await.expect(200).await;
    release.respond(200, "OK").await;
    hang_up_the_winner(h, alice, bob, b2bua, dialog).await;
}

/// Once the release BYE took its final the straggler's dialog is over
/// (RFC 3261 §15.1.2): the straggler's late BYE draws 481, and the winning
/// call stays up.
#[tokio::test(start_paused = true)]
async fn a_straggler_bye_after_its_release_completed_draws_481() {
    let (h, alice, bob, b2bua, dialog, mut uas) = bridged(
        "b2bua-fork-straggler-bye-after-release",
        (6091, 6092, 6093),
        Some(OFFER),
        ANSWER_WINNER,
        None,
    )
    .await;
    uas.respond(200, "OK").with_to_tag(STRAGGLER).with_sdp(ANSWER_STRAGGLER).await;
    bob.receive("ACK").await;
    bob.receive("BYE").await.respond(200, "OK").await;
    h.advance(Duration::from_millis(200)).await;
    uas.adopt_to_tag(STRAGGLER);
    let mut straggler = uas.dialog();
    h.allow_violation(
        "mid-dialog-tags",
        "the BYE on a dialog whose BYE completed is the deviation under test (RFC 3261 §15.1.2)",
    );
    straggler.bye().await.expect(481).await;
    hang_up_the_winner(h, alice, bob, b2bua, dialog).await;
}

/// Nothing of the straggler reached alice and her call is up: she hangs up
/// on the winner, and the call reaps clean.
async fn hang_up_the_winner(
    h: Harness,
    alice: scenario_harness::Agent,
    bob: scenario_harness::Agent,
    b2bua: B2buaSut,
    mut dialog: scenario_harness::Dialog,
) {
    h.advance(Duration::from_millis(200)).await;
    assert_eq!(alice.drain().await, 0, "nothing reached alice: her call is untouched");
    assert_eq!(b2bua.active_calls(), 1, "the bridged call survives the straggler");
    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    alice.drain().await;
    bob.drain().await;
    let _report = h.finish().await;
}

/// A delayed offer (RFC 3261 §13.2.1): the b-leg INVITE carried none, so the
/// straggler's 2xx carries an offer, and the ACK MUST carry the answer
/// (§13.2.2.4). The release answers it rejecting every stream — port 0, the
/// offered formats kept (RFC 3264 §6) — since the BYE follows at once.
#[tokio::test(start_paused = true)]
async fn a_delayed_offer_straggler_is_answered_in_its_ack() {
    let (h, alice, bob, b2bua, mut dialog, mut uas) = bridged(
        "b2bua-fork-straggler-delayed-offer",
        (6091, 6092, 6093),
        None,
        OFFER_LATE,
        Some(OFFER),
    )
    .await;
    uas.respond(200, "OK").with_to_tag(STRAGGLER).with_sdp(STRAGGLER_OFFER).await;
    let ack = bob.receive("ACK").await;
    let body = String::from_utf8_lossy(ack.request().body()).to_string();
    assert!(
        body.contains("m=audio 0 RTP/AVP 0 8"),
        "the ACK answers, rejecting the stream: {body}"
    );
    bob.receive("BYE").await.respond(200, "OK").await;

    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    settle_until(|| !b2bua.cdr_records().is_empty()).await;
    alice.drain().await;
    bob.drain().await;
    let _report = h.finish().await;
}

/// A delayed-offer straggler that repeats its 2xx after the winning dialog
/// renegotiated draws the ACK it drew first, byte for byte (RFC 3261
/// §13.2.2.4): the answer is not composed again in the session the leg moved
/// on to.
#[tokio::test(start_paused = true)]
async fn a_delayed_offer_straggler_repeat_draws_its_first_ack() {
    let (h, alice, bob, b2bua, mut dialog, mut uas) = bridged(
        "b2bua-fork-straggler-delayed-offer-repeat",
        (6091, 6092, 6093),
        None,
        OFFER_LATE,
        Some(OFFER),
    )
    .await;
    uas.respond(200, "OK").with_to_tag(STRAGGLER).with_sdp(STRAGGLER_OFFER).await;
    let first = bob.receive("ACK").await;
    bob.receive("BYE").await.respond(200, "OK").await;

    let mut reinvite = dialog.reinvite(Some(OFFER_AGAIN)).await;
    let reinvite_cseq = dialog.local_cseq();
    let mut bob_reinvite = bob.receive("INVITE").await;
    bob_reinvite.respond(200, "OK").with_sdp(OFFER_LATE_AGAIN).await;
    reinvite.expect(200).await;
    dialog.ack_for(reinvite_cseq, None).await;
    bob.receive("ACK").await;

    uas.respond(200, "OK").with_to_tag(STRAGGLER).with_sdp(STRAGGLER_OFFER).await;
    let again = bob.receive("ACK").await;
    assert_eq!(
        again.request().image(),
        first.request().image(),
        "the repeat draws the first ACK, byte for byte"
    );

    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    settle_until(|| !b2bua.cdr_records().is_empty()).await;
    alice.drain().await;
    bob.drain().await;
    let _report = h.finish().await;
}

const OFFER_AGAIN: &str = "v=0\r\no=alice 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendonly\r\n";
const OFFER_LATE_AGAIN: &str = "v=0\r\no=bob 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20001 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=recvonly\r\n";

/// RFC 3261 §12.2.1.1: each fork of one INVITE numbers its own requests, and
/// the straggler's BYE continues the straggler's sequence — fork 1 spent CSeq
/// 2 on its PRACK, so its BYE is 3, never a number it already used.
#[tokio::test(start_paused = true)]
async fn the_straggler_bye_continues_its_forks_own_sequence() {
    let h = Harness::new("b2bua-fork-straggler-cseq");
    let alice = h.agent("alice", "127.0.0.1:6101").await;
    let bob = h.agent("bob", "127.0.0.1:6102").await;
    let b2bua =
        B2buaSut::route_all_to("127.0.0.1", 6102).start(&h, "b2bua", "127.0.0.1:6103").await;
    let mut call = alice
        .invite(&bob)
        .with_sdp(OFFER)
        .with_header("Supported", "100rel")
        .through(b2bua.addr)
        .send()
        .await;
    let mut uas = bob.receive("INVITE").await;
    // Fork 1 rings reliably and is PRACKed: its CSeq 2.
    uas.respond(183, "Session Progress")
        .with_to_tag(STRAGGLER)
        .reliable(1)
        .with_sdp(ANSWER_STRAGGLER)
        .await;
    let p1 = call.expect(183).await;
    let fork1 = p1.to().tag().expect("fork1 a-facing tag").to_string();
    let rseq = p1.header::<RSeq>().expect("an RSeq").expect("readable RSeq").value();
    let mut prack = call
        .send_request(InDialogMethod::Prack)
        .with_to_tag(&fork1)
        .with_rack(&format!("{rseq} {} INVITE", Party::Caller.first_cseq()))
        .send()
        .await;
    let mut prack_at_bob = bob.receive("PRACK").await;
    assert_eq!(prack_at_bob.request().cseq().seq(), 2, "fork 1 spent CSeq 2");
    prack_at_bob.respond(200, "OK").await;
    prack.expect(200).await;
    // Fork 2 answers and wins.
    uas.adopt_to_tag(WINNER);
    uas.respond(200, "OK").with_sdp(ANSWER_WINNER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    // Fork 1 answers late: the straggler, released on its own sequence.
    uas.respond(200, "OK").with_to_tag(STRAGGLER).with_sdp(ANSWER_STRAGGLER).await;
    bob.receive("ACK").await;
    let mut straggler_bye = bob.receive("BYE").await;
    assert_eq!(straggler_bye.request().cseq().seq(), 3, "fork 1's next number after its PRACK");
    straggler_bye.respond(200, "OK").await;

    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    settle_until(|| !b2bua.cdr_records().is_empty()).await;
    alice.drain().await;
    bob.drain().await;
    let _report = h.finish().await;
}

/// RFC 3262 §3 asks only that the PRACK reached the UAS before its final: a
/// losing fork answers the caller's PRACK after the winner's 2xx retired its
/// dialog, and that 200 still reaches the caller, its record settling with
/// the retired dialog (RFC 3261 §8.1.3.3).
#[tokio::test(start_paused = true)]
async fn a_prack_answered_after_its_fork_lost_still_reaches_the_caller() {
    let h = Harness::new("b2bua-fork-straggler-late-prack-200");
    let alice = h.agent("alice", "127.0.0.1:6111").await;
    let bob = h.agent("bob", "127.0.0.1:6112").await;
    let b2bua =
        B2buaSut::route_all_to("127.0.0.1", 6112).start(&h, "b2bua", "127.0.0.1:6113").await;
    let mut call = alice
        .invite(&bob)
        .with_sdp(OFFER)
        .with_header("Supported", "100rel")
        .through(b2bua.addr)
        .send()
        .await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(183, "Session Progress")
        .with_to_tag(STRAGGLER)
        .reliable(1)
        .with_sdp(ANSWER_STRAGGLER)
        .await;
    let p1 = call.expect(183).await;
    let fork1 = p1.to().tag().expect("fork1 a-facing tag").to_string();
    let rseq = p1.header::<RSeq>().expect("an RSeq").expect("readable RSeq").value();
    let mut prack = call
        .send_request(InDialogMethod::Prack)
        .with_to_tag(&fork1)
        .with_rack(&format!("{rseq} {} INVITE", Party::Caller.first_cseq()))
        .send()
        .await;
    let mut prack_at_bob = bob.receive("PRACK").await;
    // The other fork answers while fork 1 still holds the PRACK.
    uas.adopt_to_tag(WINNER);
    uas.respond(200, "OK").with_sdp(ANSWER_WINNER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    prack_at_bob.respond(200, "OK").await;
    prack.expect(200).await;

    let mut bye = dialog.bye().await;
    let mut b_bye = bob.receive("BYE").await;
    assert_eq!(b_bye.request().to().tag(), Some(WINNER), "the hangup ends the winner");
    b_bye.respond(200, "OK").await;
    bye.expect(200).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    settle_until(|| !b2bua.cdr_records().is_empty()).await;
    alice.drain().await;
    bob.drain().await;
    let _report = h.finish().await;
}

/// A fork never heard before that answers after the winner is still a fork
/// of the INVITE: its 2xx names no dialog of the leg and is a straggler's,
/// ACKed and BYEd (RFC 3261 §13.2.2.4), the call untouched.
#[tokio::test(start_paused = true)]
async fn a_fork_unheard_until_after_the_winner_answered_is_released_as_a_straggler() {
    let h = Harness::new("b2bua-fork-straggler-late-ring");
    let alice = h.agent("alice", "127.0.0.1:6121").await;
    let bob = h.agent("bob", "127.0.0.1:6122").await;
    let b2bua =
        B2buaSut::route_all_to("127.0.0.1", 6122).start(&h, "b2bua", "127.0.0.1:6123").await;
    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(180, "Ringing").with_to_tag(WINNER).await;
    call.expect(180).await;
    uas.adopt_to_tag(WINNER);
    uas.respond(200, "OK").with_sdp(ANSWER_WINNER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;

    uas.respond(200, "OK").with_to_tag(STRAGGLER).with_sdp(ANSWER_STRAGGLER).await;
    let ack = bob.receive("ACK").await;
    assert_eq!(ack.request().to().tag(), Some(STRAGGLER), "the ACK names the late fork");
    let mut late_bye = bob.receive("BYE").await;
    assert_eq!(late_bye.request().to().tag(), Some(STRAGGLER), "the BYE ends the late fork");
    late_bye.respond(200, "OK").await;
    for _ in 0..5 {
        h.advance(Duration::from_millis(100)).await;
    }

    let mut bye = dialog.bye().await;
    let mut b_bye = bob.receive("BYE").await;
    assert_eq!(b_bye.request().to().tag(), Some(WINNER), "the hangup ends the winner");
    b_bye.respond(200, "OK").await;
    bye.expect(200).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    settle_until(|| !b2bua.cdr_records().is_empty()).await;
    assert_eq!(b2bua.cdr_records().len(), 1, "one CDR for the one call");
    alice.drain().await;
    bob.drain().await;
    let _report = h.finish().await;
}

/// A fork that answers after the call ended and its record was released is
/// still a 2xx our INVITE drew: the INVITE's transaction, orphaned by the
/// release (ADR-0034), ACKs it and BYEs its dialog (RFC 3261 §13.2.2.4).
#[tokio::test(start_paused = true)]
async fn a_fork_answering_after_the_call_was_released_is_acked_and_byed() {
    b2bua_harness::one_worker("a 2xx past the call's end is taken by the process that ended it");
    let h = Harness::new("b2bua-fork-straggler-after-release");
    let alice = h.agent("alice", ALICE).await;
    let bob = h.agent("bob", BOB).await;
    let b2bua = B2buaSut::route_all_to("127.0.0.1", 6062).start(&h, "b2bua", B2BUA).await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(180, "Ringing").with_to_tag(WINNER).await;
    call.expect(180).await;
    uas.respond(180, "Ringing").with_to_tag(STRAGGLER).await;
    call.expect(180).await;
    uas.adopt_to_tag(WINNER);
    uas.respond(200, "OK").with_sdp(ANSWER_WINNER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;

    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    settle_until(|| b2bua.is_reaped()).await;

    uas.respond(200, "OK").with_to_tag(STRAGGLER).with_sdp(ANSWER_STRAGGLER).await;
    let ack = bob.receive("ACK").await;
    assert_eq!(ack.request().to().tag(), Some(STRAGGLER), "the ACK names the late fork");
    let mut late_bye = bob.receive("BYE").await;
    assert_eq!(late_bye.request().to().tag(), Some(STRAGGLER), "the BYE ends the late fork");
    late_bye.respond(200, "OK").await;
    for _ in 0..5 {
        h.advance(Duration::from_millis(100)).await;
    }

    b2bua.assert_fully_reaped();
    settle_until(|| !b2bua.cdr_records().is_empty()).await;
    assert_eq!(b2bua.cdr_records().len(), 1, "one CDR for the one call");
    alice.drain().await;
    bob.drain().await;
    let _report = h.finish().await;
}

/// Datagrams the SUT put on the wire toward bob carrying `tag` in their To.
fn datagrams_to_bob_tagged(h: &Harness, b2bua: &B2buaSut, tag: &str) -> usize {
    h.wire_entries()
        .into_iter()
        .filter(|e| e.from == b2bua.addr && e.to == BOB.parse().unwrap())
        .filter(|e| sip_message::sniff::to_tag(&e.raw) == tag)
        .count()
}

/// The 200 OKs the SUT sent alice for her initial INVITE.
fn alice_finals(h: &Harness, b2bua: &B2buaSut) -> usize {
    h.wire_entries()
        .into_iter()
        .filter(|e| e.from == b2bua.addr && e.to == ALICE.parse().unwrap())
        .filter(|e| e.raw.starts_with(b"SIP/2.0 200 "))
        .filter(|e| sip_message::sniff::cseq_number(&e.raw) == Some(Party::Caller.first_cseq()))
        .count()
}
