//! A message the worker stops, because it states a key that may not leave on
//! its leg (ADR-0095), as a reader of the call finds it: never as one sent,
//! and its request, where it was a final, never without one.

use b2bua_harness::settle_until;
use scenario_harness::{ClientInvite, ServerTxn};
use sip_message::generators::InDialogMethod;
use sip_message::SipResponse;
use srtp::Suite;

use crate::reoffer::REOFFER;
use crate::scene::{Anchored, ANSWER, OFFER};
use crate::sealed_keys::{secured, Canary};

/// Bob's 200 to an INFO states a key in its text: alice is given the 200
/// without it, the trace has his stopped, with its bytes sealed, and every
/// message said to be sent is one that was; the call's record says what ended
/// it.
#[tokio::test(start_paused = true)]
async fn a_stopped_message_is_traced_as_stopped_and_never_as_sent() {
    let (_guard, log) = observe_testkit::test_buffer();
    let anchored = secured("anchored-stopped-traced").await;
    let scene = &anchored.scene;
    let invite = scene.alice.invite(&scene.bob).with_sdp(OFFER);
    let mut call = invite.through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    scene.bob.receive("ACK").await;
    let mut info = dialog.request(InDialogMethod::Info, None).await;
    let his = Canary::new(Suite::AeadAes256Gcm, 0x10);
    let text = format!("a=crypto:1 AEAD_AES_256_GCM {}\r\n", his.params);
    let mut asked = scene.bob.receive("INFO").await;
    asked.respond(200, "OK").with_body("text/plain", text.into_bytes()).await;
    assert_eq!(info.expect(200).await.body().as_ref(), b"", "the 200, without its text");
    scene.alice.receive("BYE").await.respond(200, "OK").await;
    scene.bob.receive("BYE").await.respond(200, "OK").await;
    settle_until(|| !scene.b2bua.cdr_records().is_empty()).await;

    let lines = log.lines();
    let stating_it = |kind: &str| {
        let of = lines.iter().filter(|line| line.contains(kind) && line.contains("sealed:"));
        of.cloned().collect::<Vec<_>>()
    };
    assert_eq!(stating_it("sip.out"), Vec::<String>::new(), "nothing stating it was sent");
    let sent = lines.iter().filter(|line| line.contains("sip.out") && line.contains("2 INFO"));
    assert_eq!(sent.filter(|line| line.contains("SIP/2.0 200 OK")).count(), 1, "the 200 was");
    let stopped = stating_it("sip.stopped");
    assert_eq!(stopped.len(), 1, "{stopped:?}");
    assert!(stopped[0].contains("SIP/2.0 200 OK"), "{stopped:?}");
    let cdrs = format!("{:?}", scene.b2bua.cdr_records());
    assert!(cdrs.contains("key-may-not-leave"), "{cdrs}");
    anchored.finish().await;
}

/// Where a refusal states a key.
#[derive(Clone, Copy, Debug)]
enum States {
    /// In its body, a text.
    Body,
    /// In a header's text.
    Header,
}

/// Bob refuses what `uas` holds 488, stating `his` key `at` a place.
async fn refuses(uas: &mut ServerTxn, at: States, his: &Canary) {
    let refusal = uas.respond(488, "Not Acceptable Here");
    let line = format!("a=crypto:1 AEAD_AES_256_GCM {}", his.params);
    match at {
        States::Body => refusal.with_body("text/plain", line.into_bytes()).await,
        States::Header => {
            refusal.with_header("Warning", &format!("399 pbx.example \"{line}\"")).await;
        }
    }
}

/// Asserts that `final_` is what stands for the refusal that states `his` key
/// `at` a place: the refusal without its body, or a 500 that says nothing of
/// it.
fn stands_for(at: States, final_: &SipResponse, his: &Canary) {
    his.is_absent("the final", final_.image());
    assert_eq!(final_.body().as_ref(), b"", "{at:?}");
    let phrase = match at {
        States::Body => "Not Acceptable Here",
        States::Header => "Server Internal Error",
    };
    assert_eq!(final_.reason(), phrase, "{at:?}");
}

fn status_of(at: States) -> u16 {
    match at {
        States::Body => 488,
        States::Header => 500,
    }
}

async fn called(anchored: &Anchored) -> (ClientInvite, ServerTxn) {
    let scene = &anchored.scene;
    let invite = scene.alice.invite(&scene.bob).with_sdp(OFFER);
    let call = invite.through(scene.b2bua.addr).send().await;
    (call, scene.bob.receive("INVITE").await)
}

/// A refusal of the first INVITE that states a key is stopped, and its caller
/// still gets one final; no trace or log holds the key.
#[tokio::test(start_paused = true)]
async fn a_stopped_refusal_of_an_invite_leaves_its_caller_a_final() {
    for at in [States::Body, States::Header] {
        let (_guard, log) = observe_testkit::test_buffer();
        let anchored = secured(&format!("anchored-stopped-refusal-{at:?}")).await;
        let scene = &anchored.scene;
        let (mut call, mut uas) = called(&anchored).await;
        let his = Canary::new(Suite::AeadAes256Gcm, 0x10);
        refuses(&mut uas, at, &his).await;
        scene.bob.receive("ACK").await;
        stands_for(at, &call.expect(status_of(at)).await, &his);
        settle_until(|| !scene.b2bua.cdr_records().is_empty()).await;
        assert_eq!(scene.b2bua.relay_counts().unwrap().keys_stopped, 1, "{at:?}");
        his.is_absent("the log and the trace", log.lines().join("\n").as_bytes());
        anchored.finish().await;
    }
}

/// So is the refusal of a re-INVITE, whose offerer gets a final before the
/// call ends.
#[tokio::test(start_paused = true)]
async fn a_stopped_refusal_of_a_reinvite_leaves_its_offerer_a_final() {
    for at in [States::Body, States::Header] {
        let anchored = secured(&format!("anchored-stopped-rerefusal-{at:?}")).await;
        let scene = &anchored.scene;
        let (mut call, mut uas) = called(&anchored).await;
        uas.respond(200, "OK").with_sdp(ANSWER).await;
        call.expect(200).await;
        let mut dialog = call.ack().await;
        scene.bob.receive("ACK").await;
        let mut reinvite = dialog.reinvite(Some(REOFFER)).await;
        let mut uas = scene.bob.receive("INVITE").await;
        let his = Canary::new(Suite::AeadAes256Gcm, 0x10);
        refuses(&mut uas, at, &his).await;
        scene.bob.receive("ACK").await;
        stands_for(at, &reinvite.expect(status_of(at)).await, &his);
        scene.alice.receive("BYE").await.respond(200, "OK").await;
        scene.bob.receive("BYE").await.respond(200, "OK").await;
        assert_eq!(scene.b2bua.relay_counts().unwrap().keys_stopped, 1, "{at:?}");
        anchored.finish().await;
    }
}
