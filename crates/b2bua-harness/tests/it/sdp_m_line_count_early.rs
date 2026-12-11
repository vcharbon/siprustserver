//! The `m=` line count of an answer the offer's own transaction does not
//! carry (RFC 3264 §6): an answer in a PRACK or an ACK to an offer in a
//! reliable provisional or a 2xx (RFC 3262 §5, RFC 3261 §13.2.1), and an
//! answer on one of two early dialogs whose offers cross (RFC 3311). Each
//! reaches the offerer with exactly its offer's m-lines. A later response to
//! an INVITE whose answer a reliable provisional carried is no answer: it
//! reaches the caller as the session the caller holds (RFC 3261 §13.2.1).
//!
//! A test whose party breaks a count on purpose waives that rule on that
//! party alone, never on the B2BUA.

use b2bua_harness::{settle_until, B2buaScene};
use scenario_harness::{Dialog, Party, ServerTxn, WaiverScope};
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
const AUDIO_VIDEO: &str = "m=audio 20000 RTP/AVP 0\r\nm=video 20002 RTP/AVP 96\r\n";

fn rseq_of(resp: &SipResponse) -> u32 {
    resp.header::<RSeq>().expect("an RSeq").expect("a readable RSeq").value()
}

fn waive_on(s: &B2buaScene, rule: &str, party: &str) {
    s.h.waive(
        WaiverScope::rule(rule, format!("{party} breaks it on purpose: what the far party receives is what this test asserts"))
            .on_party(party),
    );
}

/// alice's offerless INVITE draws bob's audio+video offer in a reliable 183;
/// alice's PRACK answers it with her audio alone (RFC 3264 §6 forbids it):
/// bob receives her answer with his video m-line rejected.
#[tokio::test(start_paused = true)]
async fn a_prack_answer_with_fewer_m_lines_reaches_the_offerer_with_them_rejected() {
    let s = B2buaScene::new("sdp-m-line-count-prack-answer").await;
    let mut call = s
        .alice
        .invite(&s.bob)
        .with_header("Supported", "100rel")
        .through(s.b2bua.addr)
        .send()
        .await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(183, "Session Progress")
        .with_header("Require", "100rel")
        .with_header("RSeq", "1")
        .with_sdp(&bob(1, AUDIO_VIDEO))
        .await;
    let early = call.expect(183).await;
    let tag = early.to().tag().expect("the early dialog's tag").to_string();
    let mut prack = call
        .send_request(InDialogMethod::Prack)
        .with_to_tag(&tag)
        .with_rack(&format!("{} {} INVITE", rseq_of(&early), Party::Caller.first_cseq()))
        .with_sdp(&alice(1, AUDIO))
        .send()
        .await;
    let mut at_bob = s.bob.receive("PRACK").await;
    let rejected = alice(1, &format!("{AUDIO}m=video 0 RTP/AVP 96\r\n"));
    assert_eq!(body_of(&at_bob), rejected, "alice's answer carries bob's two m-lines");
    at_bob.respond(200, "OK").await;
    prack.expect(200).await;

    uas.respond(200, "OK").await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    s.bob.receive("ACK").await;
    s.hangup(&mut alice_dialog).await;
    settle_until(|| !s.b2bua.cdr_records().is_empty()).await;
    s.finish().await;
}

/// alice's offerless INVITE draws bob's audio+video offer in his 2xx; her
/// ACK answers it with her audio alone (RFC 3264 §6 forbids it): bob receives
/// her answer with his video m-line rejected.
#[tokio::test(start_paused = true)]
async fn an_ack_answer_with_fewer_m_lines_reaches_the_offerer_with_them_rejected() {
    let s = B2buaScene::new("sdp-m-line-count-ack-answer").await;
    waive_on(&s, "answer-m-line-count-matches-offer", "alice");
    let mut call = s.alice.invite(&s.bob).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(&bob(1, AUDIO_VIDEO)).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack_with(Some(&alice(1, AUDIO))).await;
    let at_bob = s.bob.receive("ACK").await;
    let rejected = alice(1, &format!("{AUDIO}m=video 0 RTP/AVP 96\r\n"));
    assert_eq!(body_of(&at_bob), rejected, "alice's answer carries bob's two m-lines");
    s.hangup(&mut alice_dialog).await;
    settle_until(|| !s.b2bua.cdr_records().is_empty()).await;
    s.finish().await;
}

/// bob's two forks each offer audio in a reliable 183, which alice answers in
/// her PRACKs. alice then sends an audio+video UPDATE offer on fork 1's early
/// dialog and an audio-only one under the same `o=` on fork 2's, the second
/// before the first is answered. Fork 1's answer to her first offer reaches
/// her with that offer's two m-lines. An offerless UPDATE on fork 1 first
/// gives each fork's offer its own CSeq: the RFC audit pairs rounds by CSeq
/// alone.
#[tokio::test(start_paused = true)]
async fn an_answer_on_one_early_dialog_keeps_its_offers_m_lines_while_another_dialog_offers() {
    let s = B2buaScene::new("sdp-m-line-count-forked-updates").await;
    let mut call = s
        .alice
        .invite(&s.bob)
        .with_header("Supported", "100rel")
        .through(s.b2bua.addr)
        .send()
        .await;
    let mut uas = s.bob.receive("INVITE").await;
    let mut tags = Vec::new();
    for (fork, rseq) in [("bobfork1", "1"), ("bobfork2", "200")] {
        uas.respond(183, "Session Progress")
            .with_to_tag(fork)
            .with_header("Require", "100rel")
            .with_header("RSeq", rseq)
            .with_sdp(&bob(1, "m=audio 20000 RTP/AVP 0\r\n"))
            .await;
        let early = call.expect(183).await;
        let tag = early.to().tag().expect("the early dialog's tag").to_string();
        let mut prack = call
            .send_request(InDialogMethod::Prack)
            .with_to_tag(&tag)
            .with_rack(&format!("{} {} INVITE", rseq_of(&early), Party::Caller.first_cseq()))
            .with_sdp(&alice(1, AUDIO))
            .send()
            .await;
        s.bob.receive("PRACK").await.respond(200, "OK").await;
        prack.expect(200).await;
        tags.push(tag);
    }
    let mut bare = call.send_request(InDialogMethod::Update).with_to_tag(&tags[0]).send().await;
    s.bob.receive("UPDATE").await.respond(200, "OK").await;
    bare.expect(200).await;

    let both = alice(2, &format!("{AUDIO}m=video 10002 RTP/AVP 96\r\n"));
    let mut first = call
        .send_request(InDialogMethod::Update)
        .with_to_tag(&tags[0])
        .with_sdp(&both)
        .send()
        .await;
    let mut at_fork1 = s.bob.receive("UPDATE").await;
    assert_eq!(at_fork1.request().to().tag(), Some("bobfork1"));
    let audio_only = alice(2, &format!("{AUDIO}a=sendonly\r\n"));
    let mut second = call
        .send_request(InDialogMethod::Update)
        .with_to_tag(&tags[1])
        .with_sdp(&audio_only)
        .send()
        .await;
    let mut at_fork2 = s.bob.receive("UPDATE").await;
    assert_eq!(at_fork2.request().to().tag(), Some("bobfork2"));

    let answer = bob(2, AUDIO_VIDEO);
    at_fork1.respond(200, "OK").with_sdp(&answer).await;
    let ok = first.expect(200).await;
    assert_eq!(ok.sdp(), Some(answer.as_bytes()), "fork 1's answer reaches alice as written");
    at_fork2
        .respond(200, "OK")
        .with_sdp(&bob(2, "m=audio 20000 RTP/AVP 0\r\na=recvonly\r\n"))
        .await;
    second.expect(200).await;

    uas.respond(200, "OK").with_to_tag("bobfork1").await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    s.bob.receive("ACK").await;
    s.hangup(&mut alice_dialog).await;
    settle_until(|| !s.b2bua.cdr_records().is_empty()).await;
    s.finish().await;
}

/// alice offers audio; bob answers it in a reliable 183, which alice PRACKs.
/// alice then UPDATEs to audio+video, bob answers both, and his 2xx to the
/// INVITE repeats that answer, the session alice holds. The caller ignores a
/// later description in a response to its INVITE (RFC 3261 §13.2.1), and the
/// one it holds is the UPDATE's answer (RFC 3264 §8): the 2xx reaches alice
/// as exactly that answer.
#[tokio::test(start_paused = true)]
async fn a_final_after_an_early_update_reaches_the_caller_as_the_session_it_holds() {
    let s = B2buaScene::new("sdp-m-line-count-final-after-early-update").await;
    let answer = bob(2, AUDIO_VIDEO);
    let (ok, alice_dialog) = final_after_an_early_update(&s, &answer).await;
    assert_eq!(String::from_utf8_lossy(ok.body()), answer, "the UPDATE's answer alice holds");
    hang_up(s, alice_dialog).await;
}

/// The same call, bob's 2xx to the INVITE stating a changed session, the next
/// version with his audio moved and one stream more (RFC 3261 §13.2.1
/// forbids it): the caller ignores it, so alice receives the UPDATE's answer
/// she holds, unchanged.
#[tokio::test(start_paused = true)]
async fn a_final_changing_the_session_after_an_early_update_reaches_the_caller_unchanged() {
    let s = B2buaScene::new("sdp-m-line-count-changed-final-after-early-update").await;
    waive_on(&s, "second-answer-repeats-the-first", "bob");
    let moved =
        "m=audio 20004 RTP/AVP 0\r\nm=video 20002 RTP/AVP 96\r\nm=audio 20006 RTP/AVP 0\r\n";
    let changed = bob(3, moved);
    let (ok, alice_dialog) = final_after_an_early_update(&s, &changed).await;
    let held = bob(2, AUDIO_VIDEO);
    assert_eq!(String::from_utf8_lossy(ok.body()), held, "the UPDATE's answer alice holds");
    hang_up(s, alice_dialog).await;
}

/// alice offers audio with `100rel`; bob answers it in a reliable 183, which
/// alice PRACKs. alice then UPDATEs to audio+video and bob's answer to it
/// reaches her as written. bob's 2xx to the INVITE carries `final_sdp`, and
/// alice ACKs it: the 2xx as she receives it, and her dialog.
async fn final_after_an_early_update(s: &B2buaScene, final_sdp: &str) -> (SipResponse, Dialog) {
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
        .with_sdp(&bob(1, "m=audio 20000 RTP/AVP 0\r\n"))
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

    let both = alice(2, &format!("{AUDIO}m=video 10002 RTP/AVP 96\r\n"));
    let mut update =
        call.send_request(InDialogMethod::Update).with_to_tag(&tag).with_sdp(&both).send().await;
    let answer = bob(2, AUDIO_VIDEO);
    s.bob.receive("UPDATE").await.respond(200, "OK").with_sdp(&answer).await;
    let ok = update.expect(200).await;
    assert_eq!(ok.sdp(), Some(answer.as_bytes()), "the UPDATE's answer reaches alice as written");

    uas.respond(200, "OK").with_sdp(final_sdp).await;
    let ok = call.expect(200).await;
    let alice_dialog = call.ack().await;
    s.bob.receive("ACK").await;
    (ok, alice_dialog)
}

/// alice hangs up the call `final_after_an_early_update` answered.
async fn hang_up(s: B2buaScene, mut alice_dialog: Dialog) {
    s.hangup(&mut alice_dialog).await;
    settle_until(|| !s.b2bua.cdr_records().is_empty()).await;
    s.finish().await;
}
