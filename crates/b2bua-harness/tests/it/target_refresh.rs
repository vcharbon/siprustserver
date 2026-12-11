//! A target refresh moves the remote target of the dialog it rides (RFC 3261
//! §12.2.1.2, §12.2.2): a re-INVITE or an UPDATE (RFC 3311 §5.1), confirmed
//! or early. A refresh the B2BUA takes moves the target to the request's
//! Contact once the B2BUA sends it a reliable provisional or a 2xx, never on
//! an error final (RFC 6141 §4.6); a refresh it sends moves the target to the
//! Contact of the 2xx it takes (§12.2.1.2, RFC 6141 §4.7). Every later
//! in-dialog request on that leg names the new target as its Request-URI
//! (§12.2.1.1).
//!
//! A party moves by restating its Contact with a user part of its own
//! ([`moved`]) on the socket it already listens on, so every request reaches
//! it and its Request-URI alone tells the old target from the new.

use b2bua_harness::{settle_until, B2buaScene};
use scenario_harness::contact_form::ContactForm;
use scenario_harness::{Agent, Party};
use sip_message::generators::InDialogMethod;
use sip_message::header::RSeq;

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";
/// Each party's second description: its own session, the next version (RFC
/// 3264 §8).
const BOB_REVISED: &str = "v=0\r\no=bob 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30000 RTP/AVP 0\r\n";
const ALICE_REVISED: &str = "v=0\r\no=alice 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30001 RTP/AVP 0\r\n";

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

/// The remote target `agent`'s Contact names once [`moved`].
fn moved_target(agent: &Agent) -> String {
    let at = agent.addr();
    format!("sip:{};{MOVED}@{}:{}", agent.name(), at.ip(), at.port())
}

/// The callee re-INVITEs from a new Contact and the caller accepts. The 2xx
/// the B2BUA relays to the callee settles the refresh: the caller's BYE
/// reaches the callee at the new target.
#[tokio::test(start_paused = true)]
async fn a_callee_reinvite_moves_the_target_of_the_callee_leg() {
    let s = B2buaScene::new("target-refresh-callee-reinvite").await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    s.bob.receive("ACK").await;
    let mut bob_dialog = uas.dialog();

    moved(&s.bob);
    let mut reinvite = bob_dialog.request(InDialogMethod::Invite, Some(BOB_REVISED)).await;
    s.alice.receive("INVITE").await.respond(200, "OK").with_sdp(ALICE_REVISED).await;
    reinvite.expect(200).await;
    bob_dialog.ack(None).await;
    s.alice.receive("ACK").await;

    let mut bye = alice_dialog.bye().await;
    let mut bob_bye = s.bob.receive("BYE").await;
    let bye_target = bob_bye.request().request_uri().to_string();
    bob_bye.respond(200, "OK").await;
    bye.expect(200).await;

    settle_until(|| s.b2bua.cdr_records().len() == 1).await;
    assert_eq!(s.b2bua.cdr_records().len(), 1, "the call's CDR is written");
    assert_eq!(
        bye_target,
        moved_target(&s.bob),
        "the BYE names the Contact of the callee's re-INVITE (RFC 3261 §12.2.2)"
    );
    s.finish().await;
}

/// The callee re-INVITEs and the caller's 2xx to the relayed re-INVITE names a
/// new Contact. The ACK the B2BUA relays and the callee's later BYE both reach
/// the caller at that Contact.
#[tokio::test(start_paused = true)]
async fn a_caller_2xx_to_a_relayed_reinvite_moves_the_target_of_the_caller_leg() {
    let s = B2buaScene::new("target-refresh-caller-reinvite-2xx").await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let _alice_dialog = call.ack().await;
    s.bob.receive("ACK").await;
    let mut bob_dialog = uas.dialog();

    let mut reinvite = bob_dialog.request(InDialogMethod::Invite, Some(BOB_REVISED)).await;
    let mut alice_uas = s.alice.receive("INVITE").await;
    moved(&s.alice);
    alice_uas.respond(200, "OK").with_sdp(ALICE_REVISED).await;
    reinvite.expect(200).await;
    bob_dialog.ack(None).await;
    let ack_target = s.alice.receive("ACK").await.request().request_uri().to_string();

    let mut bye = bob_dialog.bye().await;
    let mut alice_bye = s.alice.receive("BYE").await;
    let bye_target = alice_bye.request().request_uri().to_string();
    alice_bye.respond(200, "OK").await;
    bye.expect(200).await;

    settle_until(|| s.b2bua.cdr_records().len() == 1).await;
    assert_eq!(s.b2bua.cdr_records().len(), 1, "the call's CDR is written");
    assert_eq!(
        [ack_target, bye_target],
        [moved_target(&s.alice), moved_target(&s.alice)],
        "the ACK and the BYE name the Contact of the caller's 2xx (RFC 3261 §12.2.1.2)"
    );
    s.finish().await;
}

/// The caller sends a bodiless UPDATE from a new Contact on the confirmed
/// dialog and the callee accepts. The callee's later BYE reaches the caller at
/// the new target.
#[tokio::test(start_paused = true)]
async fn a_caller_update_moves_the_target_of_the_caller_leg() {
    let s = B2buaScene::new("target-refresh-caller-update").await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    s.bob.receive("ACK").await;
    let mut bob_dialog = uas.dialog();

    moved(&s.alice);
    let mut update = alice_dialog.request(InDialogMethod::Update, None).await;
    s.bob.receive("UPDATE").await.respond(200, "OK").await;
    update.expect(200).await;

    let mut bye = bob_dialog.bye().await;
    let mut alice_bye = s.alice.receive("BYE").await;
    let bye_target = alice_bye.request().request_uri().to_string();
    alice_bye.respond(200, "OK").await;
    bye.expect(200).await;

    settle_until(|| s.b2bua.cdr_records().len() == 1).await;
    assert_eq!(s.b2bua.cdr_records().len(), 1, "the call's CDR is written");
    assert_eq!(
        bye_target,
        moved_target(&s.alice),
        "the BYE names the Contact of the caller's UPDATE (RFC 3311 §5.1, RFC 3261 §12.2.2)"
    );
    s.finish().await;
}

/// The caller sends a bodiless UPDATE on the confirmed dialog and the callee's
/// 2xx to the relayed UPDATE names a new Contact. The caller's later BYE
/// reaches the callee at that Contact.
#[tokio::test(start_paused = true)]
async fn a_callee_2xx_to_a_relayed_update_moves_the_target_of_the_callee_leg() {
    let s = B2buaScene::new("target-refresh-callee-update-2xx").await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    s.bob.receive("ACK").await;

    let mut update = alice_dialog.request(InDialogMethod::Update, None).await;
    let mut bob_uas = s.bob.receive("UPDATE").await;
    moved(&s.bob);
    bob_uas.respond(200, "OK").await;
    update.expect(200).await;

    let mut bye = alice_dialog.bye().await;
    let mut bob_bye = s.bob.receive("BYE").await;
    let bye_target = bob_bye.request().request_uri().to_string();
    bob_bye.respond(200, "OK").await;
    bye.expect(200).await;

    settle_until(|| s.b2bua.cdr_records().len() == 1).await;
    assert_eq!(s.b2bua.cdr_records().len(), 1, "the call's CDR is written");
    assert_eq!(
        bye_target,
        moved_target(&s.bob),
        "the BYE names the Contact of the callee's 2xx to UPDATE (RFC 3261 §12.2.1.2)"
    );
    s.finish().await;
}

/// The callee re-INVITEs from a new Contact and the caller refuses it 488.
/// The relayed error final leaves the target where it was (RFC 6141 §4.6):
/// the caller's BYE reaches the callee at its first Contact.
#[tokio::test(start_paused = true)]
async fn a_refused_callee_reinvite_keeps_the_target_of_the_callee_leg() {
    let s = B2buaScene::new("target-refresh-refused-reinvite").await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    s.bob.receive("ACK").await;
    let mut bob_dialog = uas.dialog();

    moved(&s.bob);
    let mut reinvite = bob_dialog.request(InDialogMethod::Invite, Some(BOB_REVISED)).await;
    s.alice.receive("INVITE").await.respond(488, "Not Acceptable Here").await;
    reinvite.expect(488).await;
    s.alice.drain().await;
    s.bob.drain().await;

    let mut bye = alice_dialog.bye().await;
    let mut bob_bye = s.bob.receive("BYE").await;
    let bye_target = bob_bye.request().request_uri().to_string();
    bob_bye.respond(200, "OK").await;
    bye.expect(200).await;

    settle_until(|| s.b2bua.cdr_records().len() == 1).await;
    assert_eq!(s.b2bua.cdr_records().len(), 1, "the call's CDR is written");
    assert_eq!(
        bye_target,
        first_target(&s.bob),
        "the BYE names the callee's first Contact: a refused refresh moves nothing"
    );
    s.finish().await;
}

/// The caller sends a bodiless UPDATE from a new Contact on the early dialog
/// a reliable 183 opened and her PRACK acknowledged, and the callee accepts
/// it before answering. The callee's BYE after the answer reaches the caller
/// at the new target.
#[tokio::test(start_paused = true)]
async fn an_early_caller_update_moves_the_target_of_the_caller_leg() {
    let s = B2buaScene::new("target-refresh-early-caller-update").await;
    let mut call = s
        .alice
        .invite(&s.bob)
        .with_sdp(OFFER)
        .with_header("Supported", "100rel")
        .through(s.b2bua.addr)
        .send()
        .await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(183, "Session Progress").reliable(1).with_sdp(ANSWER).await;
    let progress = call.expect(183).await;
    let early_tag = progress.to().tag().expect("an early dialog tag on the 183").to_string();
    let rseq = progress.header::<RSeq>().expect("an RSeq").expect("a readable RSeq").value();
    let mut prack = call
        .send_request(InDialogMethod::Prack)
        .with_to_tag(&early_tag)
        .with_rack(&format!("{rseq} {} INVITE", Party::Caller.first_cseq()))
        .send()
        .await;
    s.bob.receive("PRACK").await.respond(200, "OK").await;
    prack.expect(200).await;

    moved(&s.alice);
    let mut update = call.send_request(InDialogMethod::Update).with_to_tag(&early_tag).send().await;
    s.bob.receive("UPDATE").await.respond(200, "OK").await;
    update.expect(200).await;

    uas.respond(200, "OK").await;
    call.expect(200).await;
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
    assert_eq!(
        bye_target,
        moved_target(&s.alice),
        "the BYE names the Contact of the caller's early UPDATE (RFC 3311 §5.1)"
    );
    s.finish().await;
}
