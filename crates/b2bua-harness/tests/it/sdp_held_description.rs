//! A later response to an INVITE whose offer a reliable provisional answered
//! states a description the caller ignores (RFC 3261 §13.2.1, RFC 3262 §5).
//! The callee who gave that answer sends it: the caller receives the session
//! she holds, the far side of the last completed offer/answer exchange on her
//! dialog, byte for byte, so a version the callee stated there is one the
//! caller never receives. The callee's next offer reaches the caller restated
//! as the next version of the session she holds (RFC 3264 §8). Where an offer
//! left toward the caller after that session, refused or still open, the
//! response carries no description (RFC 6337 §3.1.1).
//!
//! ```text
//!   INVITE(offer v1) → 183(100rel, answer v1) → PRACK → 200(PRACK)
//!   alice: UPDATE(offer v2) → bob → 200(UPDATE, answer v2) → alice
//!   bob: 18x / 200(INVITE) stating v3      → alice: v2, byte for byte
//!   bob: re-INVITE(offer v4)               → alice: the offer as v3
//! ```
//!
//! A test whose party breaks a rule on purpose waives that rule on that party
//! alone; one waiver on the B2BUA pins an open defect.

use std::sync::Arc;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{CallFailureResponse, NewCallResponse, ScriptedDecisionEngine};
use b2bua_harness::{settle_until, B2buaScene, B2buaSut};
use scenario_harness::{ClientInvite, Dialog, Harness, InDialogTxn, Party, ServerTxn, WaiverScope};
use sip_message::generators::InDialogMethod;
use sip_message::header::{HeaderName, RSeq};
use sip_message::types::SipResponse;

fn body_of(txn: &ServerTxn) -> String {
    String::from_utf8_lossy(txn.request().body()).into_owned()
}

fn described(origin: &str, m: &str) -> String {
    let at = origin.rsplit(' ').next().unwrap_or_default();
    format!("v=0\r\no={origin}\r\ns=-\r\nc=IN IP4 {at}\r\nt=0 0\r\n{m}")
}

fn alice(version: u64, m: &str) -> String {
    described(&format!("alice 1 {version} IN IP4 192.0.2.10"), m)
}

fn bob(version: u64, m: &str) -> String {
    described(&format!("bob 7 {version} IN IP4 192.0.2.20"), m)
}

const AUDIO: &str = "m=audio 10000 RTP/AVP 0\r\n";
const ALICE_BOTH: &str = "m=audio 10000 RTP/AVP 0\r\nm=video 10002 RTP/AVP 96\r\n";
const BOB_AUDIO: &str = "m=audio 20000 RTP/AVP 0\r\n";
const BOB_BOTH: &str = "m=audio 20000 RTP/AVP 0\r\nm=video 20002 RTP/AVP 96\r\n";
/// bob's session moved: his audio on another port.
const BOB_MOVED: &str = "m=audio 20004 RTP/AVP 0\r\nm=video 20002 RTP/AVP 96\r\n";
/// bob's audio alone, moved to another port.
const BOB_MOVED_AUDIO: &str = "m=audio 20004 RTP/AVP 0\r\n";
/// bob's re-offer: his audio on a third port.
const BOB_REOFFER: &str = "m=audio 20008 RTP/AVP 0\r\nm=video 20002 RTP/AVP 96\r\n";

fn rseq_of(resp: &SipResponse) -> u32 {
    resp.header::<RSeq>().expect("an RSeq").expect("a readable RSeq").value()
}

fn waive_on(s: &B2buaScene, rule: &str, party: &str) {
    s.h.waive(
        WaiverScope::rule(
            rule,
            format!("{party} breaks it on purpose: what the far party receives is what this test asserts"),
        )
        .on_party(party),
    );
}

/// The call so far: alice's INVITE, bob's reliable 183 answering it, alice's
/// PRACK, and what then crossed the early dialog: alice's INVITE, its tag on
/// her face, and bob's server transaction.
struct Early {
    call: ClientInvite,
    tag: String,
    uas: ServerTxn,
}

/// alice offers audio with `100rel`; bob answers it in a reliable 183 at
/// version 1, which alice PRACKs.
async fn reliably_answered(s: &B2buaScene) -> Early {
    let mut call = s
        .alice
        .invite(&s.bob)
        .with_header("Supported", "100rel")
        .with_sdp(&alice(1, AUDIO))
        .through(s.b2bua.addr)
        .send()
        .await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(183, "Session Progress")
        .with_header("Require", "100rel")
        .with_header("RSeq", "1")
        .with_sdp(&bob(1, BOB_AUDIO))
        .await;
    let early = call.expect(183).await;
    let tag = early.to().tag().expect("the early dialog's tag").to_string();
    let mut prack = call
        .send_request(InDialogMethod::Prack)
        .with_to_tag(&tag)
        .with_rack(&format!("{} {} INVITE", rseq_of(&early), Party::Caller.first_cseq()))
        .send()
        .await;
    s.bob.receive("PRACK").await.respond(200, "OK").await;
    prack.expect(200).await;
    Early { call, tag, uas }
}

/// [`reliably_answered`], then alice UPDATEs to audio+video and bob's answer
/// at version 2 reaches her as written.
async fn answered_then_updated(s: &B2buaScene) -> Early {
    let mut early = reliably_answered(s).await;
    let both = alice(2, ALICE_BOTH);
    let mut update = early
        .call
        .send_request(InDialogMethod::Update)
        .with_to_tag(&early.tag)
        .with_sdp(&both)
        .send()
        .await;
    let answer = bob(2, BOB_BOTH);
    s.bob.receive("UPDATE").await.respond(200, "OK").with_sdp(&answer).await;
    let ok = update.expect(200).await;
    assert_eq!(ok.sdp(), Some(answer.as_bytes()), "the UPDATE's answer reaches alice as written");
    early
}

/// bob's 2xx to the INVITE carries `final_sdp`; alice ACKs it. The 2xx as she
/// receives it, her dialog and bob's.
async fn final_with(s: &B2buaScene, mut early: Early, final_sdp: &str) -> (SipResponse, Dialog) {
    early.uas.respond(200, "OK").with_sdp(final_sdp).await;
    let ok = early.call.expect(200).await;
    let alice_dialog = early.call.ack().await;
    s.bob.receive("ACK").await;
    (ok, alice_dialog)
}

/// bob's 2xx to the INVITE carries `final_sdp`, which reaches alice as the
/// UPDATE's answer she holds; alice ACKs it. Her dialog and bob's.
async fn answer_with(s: &B2buaScene, early: Early, final_sdp: &str) -> (Dialog, Dialog) {
    let bob_dialog = early.uas.dialog();
    let (ok, alice_dialog) = final_with(s, early, final_sdp).await;
    assert_eq!(
        String::from_utf8_lossy(ok.body()),
        bob(2, BOB_BOTH),
        "the UPDATE's answer alice holds"
    );
    (alice_dialog, bob_dialog)
}

/// `ok` carries no body, so no description: no `Content-Type` either.
fn assert_no_description(ok: &SipResponse, why: &str) {
    assert_eq!(String::from_utf8_lossy(ok.body()), "", "{why}");
    assert_eq!(ok.raw(HeaderName::ContentType).next(), None, "{why}: no Content-Type");
}

/// alice hangs up the call; it ends clean.
async fn hang_up(s: B2buaScene, mut alice_dialog: Dialog) {
    s.hangup(&mut alice_dialog).await;
    settle_until(|| !s.b2bua.cdr_records().is_empty()).await;
    s.finish().await;
}

/// bob re-offers at version 4: alice receives it as version 3, the next one
/// of the session she holds, and her answer reaches bob as written; the call
/// ends.
async fn reoffer_then_hang_up(s: B2buaScene, alice_dialog: Dialog, mut bob_dialog: Dialog) {
    let mut txn = bob_dialog.request(InDialogMethod::Invite, Some(&bob(4, BOB_REOFFER))).await;
    let mut at_alice = s.alice.receive("INVITE").await;
    assert_eq!(body_of(&at_alice), bob(3, BOB_REOFFER), "bob's re-offer as the next version");
    let answer = alice(3, ALICE_BOTH);
    at_alice.respond(200, "OK").with_sdp(&answer).await;
    let ok = txn.expect(200).await;
    assert_eq!(ok.sdp(), Some(answer.as_bytes()), "alice's answer as written");
    bob_dialog.ack(None).await;
    s.alice.receive("ACK").await;
    hang_up(s, alice_dialog).await;
}

/// bob's early UPDATE offer at version 2, his audio moved, reaches alice as
/// written: his UPDATE transaction and alice's server transaction of it.
async fn bobs_early_offer(s: &B2buaScene, early: &Early) -> (InDialogTxn, ServerTxn) {
    let moved = bob(2, BOB_MOVED_AUDIO);
    let update = early.uas.dialog().request(InDialogMethod::Update, Some(&moved)).await;
    let at_alice = s.alice.receive("UPDATE").await;
    assert_eq!(body_of(&at_alice), moved, "bob's UPDATE offer as written");
    (update, at_alice)
}

/// bob's 2xx states his session moved, at version 3 (RFC 3261 §13.2.1 forbids
/// it): alice receives the UPDATE's answer she holds, and bob's later
/// re-offer at version 4 reaches her as version 3.
#[tokio::test(start_paused = true)]
async fn a_version_spent_in_an_ignored_final_is_skipped_on_the_next_offer() {
    let s = B2buaScene::new("sdp-held-version-spent-in-final").await;
    waive_on(&s, "second-answer-repeats-the-first", "bob");
    let early = answered_then_updated(&s).await;
    let (alice_dialog, bob_dialog) = answer_with(&s, early, &bob(3, BOB_MOVED)).await;
    reoffer_then_hang_up(s, alice_dialog, bob_dialog).await;
}

/// bob's 180 states his session moved, at version 3, and his 2xx then states
/// his streams at version 1 (both forbidden, RFC 3261 §13.2.1, RFC 3264 §8):
/// alice receives each as the UPDATE's answer she holds. Version 1, below
/// the one she holds, spends nothing, so his re-offer at version 4 still
/// reaches alice as version 3.
#[tokio::test(start_paused = true)]
async fn a_version_below_the_held_one_spends_nothing() {
    let s = B2buaScene::new("sdp-held-version-below-held").await;
    waive_on(&s, "second-answer-repeats-the-first", "bob");
    waive_on(&s, "sdp-origin-continuity", "bob");
    let mut early = answered_then_updated(&s).await;
    early.uas.respond(180, "Ringing").with_sdp(&bob(3, BOB_MOVED)).await;
    let ringing = early.call.expect(180).await;
    assert_eq!(
        String::from_utf8_lossy(ringing.body()),
        bob(2, BOB_BOTH),
        "the UPDATE's answer alice holds"
    );
    let (alice_dialog, bob_dialog) = answer_with(&s, early, &bob(1, BOB_BOTH)).await;
    reoffer_then_hang_up(s, alice_dialog, bob_dialog).await;
}

/// bob's early UPDATE offer moves his audio, and alice refuses it 488 (RFC
/// 3311 §5.2): she still holds his reliable answer, with an offer sent after
/// it. bob's 2xx to the INVITE repeats that answer, a version below his
/// refused offer's (RFC 3264 §8, waived on bob), and reaches alice with no
/// description: the answer she holds would go back below that version too,
/// and a later response to the INVITE needs none (RFC 6337 §3.1.1).
#[tokio::test(start_paused = true)]
async fn a_final_after_a_refused_early_offer_carries_no_description() {
    let s = B2buaScene::new("sdp-held-final-after-a-refused-early-offer").await;
    waive_on(&s, "sdp-origin-continuity", "bob");
    let early = reliably_answered(&s).await;
    let (mut update, mut at_alice) = bobs_early_offer(&s, &early).await;
    at_alice.respond(488, "Not Acceptable Here").await;
    update.expect(488).await;
    let (ok, alice_dialog) = final_with(&s, early, &bob(1, BOB_AUDIO)).await;
    assert_no_description(&ok, "alice holds bob's reliable answer, an offer sent after it");
    hang_up(s, alice_dialog).await;
}

/// bob's early UPDATE offer moves his audio, and alice answers it: she holds
/// that offer (RFC 3264 §8). bob's 2xx to the INVITE repeats it and reaches
/// alice as exactly that offer, byte for byte.
#[tokio::test(start_paused = true)]
async fn a_final_after_an_early_offer_the_caller_answered_repeats_that_offer() {
    let s = B2buaScene::new("sdp-held-final-after-an-answered-early-offer").await;
    let early = reliably_answered(&s).await;
    let (mut update, mut at_alice) = bobs_early_offer(&s, &early).await;
    let answer = alice(2, "m=audio 10004 RTP/AVP 0\r\n");
    at_alice.respond(200, "OK").with_sdp(&answer).await;
    let answered = update.expect(200).await;
    assert_eq!(answered.sdp(), Some(answer.as_bytes()), "alice's answer as written");
    let moved = bob(2, BOB_MOVED_AUDIO);
    let (ok, alice_dialog) = final_with(&s, early, &moved).await;
    assert_eq!(String::from_utf8_lossy(ok.body()), moved, "the offer alice answered");
    hang_up(s, alice_dialog).await;
}

/// bob1 answers alice's offer in a reliable 183 she PRACKs, then refuses the
/// call 503, and the call reroutes to bob2, whose 2xx reaches alice under the
/// early dialog's tag. bob2 never described the session alice holds: his 2xx
/// is laid on her INVITE's offer, restated as the next version of that
/// session. RFC 3261 §13.2.1 has alice ignore it, so she never learns bob2's
/// session. That is an open defect of the B2BUA, charged by
/// `second-answer-repeats-the-first` and waived on it here: telling her needs
/// an UPDATE before the 2xx, a re-INVITE after the ACK, or a new tag.
#[tokio::test(start_paused = true)]
async fn a_final_after_a_reroute_behind_a_reliable_answer_is_laid_on_the_invites_offer() {
    const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
    const BOB1: &str = "v=0\r\no=bob 7 1 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";
    const BOB2: &str = "v=0\r\no=carol 9 1 IN IP4 192.0.2.30\r\ns=-\r\nc=IN IP4 192.0.2.30\r\nt=0 0\r\nm=audio 30000 RTP/AVP 0\r\n";
    const BOB2_AS_NEXT_VERSION: &str = "v=0\r\no=bob 7 2 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.30\r\nt=0 0\r\nm=audio 30000 RTP/AVP 0\r\n";
    let h = Harness::new("sdp-held-final-after-a-reroute-behind-a-reliable-answer");
    h.waive(
        WaiverScope::rule(
            "second-answer-repeats-the-first",
            "open defect: after a reroute behind a reliable answer, the B2BUA never \
             re-describes the new destination's session to the caller",
        )
        .on_party("b2bua"),
    );
    let alice = h.agent("alice", "127.0.0.1:7716").await;
    let bob1 = h.agent("bob1", "127.0.0.1:7717").await;
    let bob2 = h.agent("bob2", "127.0.0.1:7718").await;
    let decision = Arc::new(
        ScriptedDecisionEngine::builder()
            .fallback(|_req| {
                let mut r = route_to("127.0.0.1", 7717);
                r.callback_context = Some("reroute-on-failure".into());
                NewCallResponse::Route(r)
            })
            .on_failure(|_req| CallFailureResponse::Route(route_to("127.0.0.1", 7718)))
            .build(),
    );
    let b2bua = B2buaSut::builder(decision).start(&h, "b2bua", "127.0.0.1:7719").await;

    let mut call = alice
        .invite(&bob1)
        .with_sdp(OFFER)
        .with_header("Supported", "100rel")
        .through(b2bua.addr)
        .send()
        .await;
    let mut uas1 = bob1.receive("INVITE").await;
    uas1.respond(183, "Session Progress").reliable(1).with_sdp(BOB1).await;
    let early = call.expect(183).await;
    assert_eq!(early.sdp(), Some(BOB1.as_bytes()), "bob1's reliable answer as written");
    let mut prack = call.try_prack(&early).await.expect("the 183 is reliable");
    bob1.receive("PRACK").await.respond(200, "OK").await;
    prack.expect(200).await;
    uas1.respond(503, "Service Unavailable").await;
    bob1.receive("ACK").await;

    let mut uas2 = bob2.receive("INVITE").await;
    uas2.respond(200, "OK").with_sdp(BOB2).await;
    let ok = call.expect(200).await;
    assert_eq!(ok.to().tag(), early.to().tag(), "the 2xx confirms the early dialog");
    assert_eq!(
        String::from_utf8_lossy(ok.body()),
        BOB2_AS_NEXT_VERSION,
        "bob2's answer laid on alice's offer, as the next version of the session she holds",
    );
    let mut dialog = call.ack().await;
    bob2.receive("ACK").await;
    let mut bye = dialog.bye().await;
    bob2.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    settle_until(|| !b2bua.cdr_records().is_empty()).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    assert_eq!(b2bua.cdr_records().len(), 1, "one call record");
    let _report = h.finish().await;
}
