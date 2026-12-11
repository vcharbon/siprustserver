//! A later response to an INVITE whose offer a reliable provisional answered
//! states a description the caller ignores (RFC 3261 §13.2.1, RFC 3262 §5):
//! the B2BUA sends the caller the last description it sent on that dialog, so
//! a version the callee stated there is one the caller never receives. The
//! callee's next offer reaches the caller restated as the next version of the
//! session the caller holds (RFC 3264 §8).
//!
//! ```text
//!   INVITE(offer v1) → 183(100rel, answer v1) → PRACK → 200(PRACK)
//!   alice: UPDATE(offer v2) → bob → 200(UPDATE, answer v2) → alice
//!   bob: 18x / 200(INVITE) stating v3      → alice: v2, byte for byte
//!   bob: re-INVITE(offer v4)               → alice: the offer as v3
//! ```
//!
//! A test whose party breaks a rule on purpose waives that rule on that party
//! alone, never on the B2BUA.

use b2bua_harness::{settle_until, B2buaScene};
use scenario_harness::{ClientInvite, Dialog, Party, ServerTxn, WaiverScope};
use sip_message::generators::InDialogMethod;
use sip_message::header::RSeq;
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
/// PRACK, then her audio+video UPDATE and bob's answer at version 2, which
/// reaches her as written.
struct Early {
    call: ClientInvite,
    uas: ServerTxn,
}

/// alice offers audio with `100rel`; bob answers it in a reliable 183, which
/// alice PRACKs; alice UPDATEs to audio+video and bob answers it.
async fn answered_then_updated(s: &B2buaScene) -> Early {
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

    let both = alice(2, ALICE_BOTH);
    let mut update =
        call.send_request(InDialogMethod::Update).with_to_tag(&tag).with_sdp(&both).send().await;
    let answer = bob(2, BOB_BOTH);
    s.bob.receive("UPDATE").await.respond(200, "OK").with_sdp(&answer).await;
    let ok = update.expect(200).await;
    assert_eq!(ok.sdp(), Some(answer.as_bytes()), "the UPDATE's answer reaches alice as written");
    Early { call, uas }
}

/// bob's 2xx to the INVITE carries `final_sdp`, which reaches alice as the
/// UPDATE's answer she holds; alice ACKs it. Her dialog and bob's.
async fn answer_with(s: &B2buaScene, mut early: Early, final_sdp: &str) -> (Dialog, Dialog) {
    early.uas.respond(200, "OK").with_sdp(final_sdp).await;
    let ok = early.call.expect(200).await;
    assert_eq!(
        String::from_utf8_lossy(ok.body()),
        bob(2, BOB_BOTH),
        "the UPDATE's answer alice holds"
    );
    let alice_dialog = early.call.ack().await;
    s.bob.receive("ACK").await;
    (alice_dialog, early.uas.dialog())
}

/// bob re-offers at version 4: alice receives it as version 3, the next one
/// of the session she holds, and her answer reaches bob as written; the call
/// ends.
async fn reoffer_then_hang_up(s: B2buaScene, mut alice_dialog: Dialog, mut bob_dialog: Dialog) {
    let mut txn = bob_dialog.request(InDialogMethod::Invite, Some(&bob(4, BOB_REOFFER))).await;
    let mut at_alice = s.alice.receive("INVITE").await;
    assert_eq!(body_of(&at_alice), bob(3, BOB_REOFFER), "bob's re-offer as the next version");
    let answer = alice(3, ALICE_BOTH);
    at_alice.respond(200, "OK").with_sdp(&answer).await;
    let ok = txn.expect(200).await;
    assert_eq!(ok.sdp(), Some(answer.as_bytes()), "alice's answer as written");
    bob_dialog.ack(None).await;
    s.alice.receive("ACK").await;

    s.hangup(&mut alice_dialog).await;
    settle_until(|| !s.b2bua.cdr_records().is_empty()).await;
    s.finish().await;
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
