//! An unreliable provisional settles no target refresh (RFC 6141 §4.6,
//! §4.7): only a reliable provisional or a 2xx does. The callee re-INVITEs;
//! the caller rings with a 180 the re-INVITE asked no reliability of, then
//! answers. A request sent on the moved party's leg between the 180 and the
//! 2xx names its old target; one sent after the 2xx names the new. Each
//! scenario moves one party: the callee, whose refresh the B2BUA answers, or
//! the caller, whose answers to the refresh it relays the B2BUA takes.
//!
//! A party moves by restating its Contact with a user part of its own
//! ([`moved`]) on the socket it already listens on, so every request reaches
//! it and its Request-URI alone tells the old target from the new.

use std::time::Duration;

use b2bua_harness::{settle_until, B2buaScene, B2buaSut};
use scenario_harness::contact_form::ContactForm;
use scenario_harness::{Agent, Dialog};
use sip_message::generators::InDialogMethod;

/// The keepalive interval of the B2BUA that probes the caller while her
/// answer rings.
const KEEPALIVE_SEC: i64 = 5;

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

/// The confirmed call: alice's dialog and bob's.
async fn answered(s: &B2buaScene) -> (Dialog, Dialog) {
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let alice_dialog = call.ack().await;
    s.bob.receive("ACK").await;
    (alice_dialog, uas.dialog())
}

/// A bodiless INFO `from` sends on its dialog, as it reaches `to`: its
/// Request-URI.
async fn info_target(from: &mut Dialog, to: &Agent) -> String {
    let mut info = from.request(InDialogMethod::Info, None).await;
    let mut at = to.receive("INFO").await;
    let target = at.request().request_uri().to_string();
    at.respond(200, "OK").await;
    info.expect(200).await;
    target
}

/// The callee re-INVITEs from a new Contact; the B2BUA relays the caller's
/// unreliable 180 to him, which leaves his refresh pending, then her 2xx,
/// which settles it. The caller's INFO between them reaches him at his first
/// Contact, her BYE after them at the new one.
#[tokio::test(start_paused = true)]
async fn an_unreliable_180_relayed_to_a_callee_refresh_leaves_its_target() {
    let s = B2buaScene::new("target-refresh-unreliable-180-sent").await;
    let (mut alice_dialog, mut bob_dialog) = answered(&s).await;

    moved(&s.bob);
    let mut reinvite = bob_dialog.request(InDialogMethod::Invite, Some(BOB_REVISED)).await;
    let mut alice_uas = s.alice.receive("INVITE").await;
    alice_uas.respond(180, "Ringing").await;
    reinvite.expect(180).await;
    let info_target = info_target(&mut alice_dialog, &s.bob).await;

    alice_uas.respond(200, "OK").with_sdp(ALICE_REVISED).await;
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
        [info_target, bye_target],
        [first_target(&s.bob), moved_target(&s.bob)],
        "the INFO after the unreliable 180 names the callee's first Contact, the BYE after the \
         2xx his re-INVITE's (RFC 6141 §4.6)"
    );
    s.finish().await;
}

/// The callee re-INVITEs; the caller rings with an unreliable 180 from a new
/// Contact, then answers from it. The B2BUA takes the 180 without moving her
/// target, the 2xx moving it: its keepalive OPTIONS between them reaches her
/// at her first Contact, the callee's BYE after them at the new one.
#[tokio::test(start_paused = true)]
async fn an_unreliable_180_taken_to_a_relayed_refresh_leaves_the_target() {
    let s = B2buaScene::with_b2bua("target-refresh-unreliable-180-taken", |bob_port| {
        B2buaSut::route_all_to("127.0.0.1", bob_port)
            .tune(|c| c.keepalive_interval_sec = KEEPALIVE_SEC)
    })
    .await;
    let (_alice_dialog, mut bob_dialog) = answered(&s).await;

    let mut reinvite = bob_dialog.request(InDialogMethod::Invite, Some(BOB_REVISED)).await;
    let mut alice_uas = s.alice.receive("INVITE").await;
    moved(&s.alice);
    alice_uas.respond(180, "Ringing").await;
    reinvite.expect(180).await;
    s.h.advance(Duration::from_secs(KEEPALIVE_SEC.unsigned_abs())).await;
    let mut options = s.alice.receive("OPTIONS").await;
    let options_target = options.request().request_uri().to_string();
    options.respond(200, "OK").await;
    s.bob.receive("OPTIONS").await.respond(200, "OK").await;

    alice_uas.respond(200, "OK").with_sdp(ALICE_REVISED).await;
    reinvite.expect(200).await;
    bob_dialog.ack(None).await;
    s.alice.receive("ACK").await;

    let mut bye = bob_dialog.bye().await;
    let mut alice_bye = s.alice.receive("BYE").await;
    let bye_target = alice_bye.request().request_uri().to_string();
    alice_bye.respond(200, "OK").await;
    bye.expect(200).await;

    settle_until(|| s.b2bua.cdr_records().len() == 1).await;
    assert_eq!(s.b2bua.cdr_records().len(), 1, "the call's CDR is written");
    assert_eq!(
        [options_target, bye_target],
        [first_target(&s.alice), moved_target(&s.alice)],
        "the OPTIONS after the unreliable 180 names the caller's first Contact, the BYE after \
         the 2xx her 2xx's (RFC 6141 §4.7, RFC 3261 §12.2.1.2)"
    );
    s.finish().await;
}
