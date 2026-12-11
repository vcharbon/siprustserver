//! A target refresh moves the remote target of the one dialog it rides (RFC
//! 3261 §12.2.2), never that of another dialog of the same INVITE: a
//! caller-facing dialog opened after the caller refreshed a sibling starts at
//! the Contact of her INVITE (§12.1.1).
//!
//! The callee forks. Fork 1 opens an early dialog with a reliable 183 the
//! caller PRACKs, and the caller sends a bodiless UPDATE on it from a new
//! Contact ([`moved`]) on the socket she already listens on, which the callee
//! accepts. Fork 2 then answers, ringing first or not; the callee's BYE on
//! fork 2's dialog reaches the caller at her INVITE's Contact.

use b2bua_harness::{settle_until, B2buaScene};
use scenario_harness::contact_form::ContactForm;
use scenario_harness::{Agent, Party};
use sip_message::generators::InDialogMethod;
use sip_message::header::RSeq;

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
/// Each fork's answer to the INVITE's offer: a session of its own.
const FORK1_ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";
const FORK2_ANSWER: &str = "v=0\r\no=bob 2 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20002 RTP/AVP 0\r\n";

/// The user-part parameter a moved party's Contact carries.
const MOVED: &str = "moved=1";

/// `agent` states its Contact as `sip:<name>;moved=1@<its socket>` on every
/// message it sends from now on.
fn moved(agent: &Agent) {
    agent.contact_in(ContactForm { user_param: Some(MOVED.into()), ..ContactForm::default() });
}

/// The remote target `agent`'s first Contact names.
fn first_target(agent: &Agent) -> String {
    let at = agent.addr();
    format!("sip:{}@{}:{}", agent.name(), at.ip(), at.port())
}

/// The caller refreshes fork 1's early dialog, then fork 2 answers, after a
/// 180 of its own when `fork2_rings`. Returns the Request-URI of the callee's
/// BYE on fork 2's dialog as it reaches the caller.
async fn bye_target_after_a_sibling_refresh(s: &B2buaScene, fork2_rings: bool) -> String {
    let mut call = s
        .alice
        .invite(&s.bob)
        .with_sdp(OFFER)
        .with_header("Supported", "100rel")
        .through(s.b2bua.addr)
        .send()
        .await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond_early("fork1", 183, "Session Progress").reliable(1).with_sdp(FORK1_ANSWER).await;
    let progress = call.expect(183).await;
    let fork1_tag = progress.to().tag().expect("fork 1's a-facing tag").to_string();
    let rseq = progress.header::<RSeq>().expect("an RSeq").expect("a readable RSeq").value();
    let mut prack = call
        .send_request(InDialogMethod::Prack)
        .with_to_tag(&fork1_tag)
        .with_rack(&format!("{rseq} {} INVITE", Party::Caller.first_cseq()))
        .send()
        .await;
    s.bob.receive("PRACK").await.respond(200, "OK").await;
    prack.expect(200).await;

    moved(&s.alice);
    let mut update = call.send_request(InDialogMethod::Update).with_to_tag(&fork1_tag).send().await;
    s.bob.receive("UPDATE").await.respond(200, "OK").await;
    update.expect(200).await;

    if fork2_rings {
        uas.respond_early("fork2", 180, "Ringing").await;
        let ringing = call.expect(180).await;
        assert_ne!(ringing.to().tag(), Some(fork1_tag.as_str()), "fork 2 rings on its own tag");
        uas.win("fork2");
    } else {
        uas.answer_unrung();
    }
    uas.respond(200, "OK").with_sdp(FORK2_ANSWER).await;
    let ok = call.expect(200).await;
    assert_ne!(ok.to().tag(), Some(fork1_tag.as_str()), "fork 2 answers on its own tag");
    let _alice_dialog = call.ack().await;
    s.bob.receive("ACK").await;
    let mut bob_dialog = uas.dialog();

    let mut bye = bob_dialog.bye().await;
    let mut alice_bye = s.alice.receive("BYE").await;
    let bye_target = alice_bye.request().request_uri().to_string();
    alice_bye.respond(200, "OK").await;
    bye.expect(200).await;

    settle_until(|| s.b2bua.cdr_records().len() == 1).await;
    assert_eq!(s.b2bua.cdr_records().len(), 1, "the call's CDR is written");
    bye_target
}

/// Fork 2 answers without ringing: the caller-facing dialog its 2xx opens
/// starts at the caller's INVITE Contact.
#[tokio::test(start_paused = true)]
async fn an_unrung_fork_answer_after_a_sibling_refresh_targets_the_invite_contact() {
    let s = B2buaScene::new("target-refresh-forked-unrung-answer").await;
    let bye_target = bye_target_after_a_sibling_refresh(&s, false).await;
    assert_eq!(
        bye_target,
        first_target(&s.alice),
        "the BYE names the caller's INVITE Contact: her UPDATE refreshed fork 1's dialog alone \
         (RFC 3261 §12.1.1, §12.2.2)"
    );
    s.finish().await;
}

/// Fork 2 rings after the refresh, then answers: the caller-facing early
/// dialog its 180 opens starts at the caller's INVITE Contact.
#[tokio::test(start_paused = true)]
async fn a_fork_rung_after_a_sibling_refresh_targets_the_invite_contact() {
    let s = B2buaScene::new("target-refresh-forked-rung-answer").await;
    let bye_target = bye_target_after_a_sibling_refresh(&s, true).await;
    assert_eq!(
        bye_target,
        first_target(&s.alice),
        "the BYE names the caller's INVITE Contact: her UPDATE refreshed fork 1's dialog alone \
         (RFC 3261 §12.1.1, §12.2.2)"
    );
    s.finish().await;
}
