//! A message the worker stops, because it states a key that may not leave on
//! its leg (ADR-0095), as a reader of the call finds it: never as one sent.

use b2bua_harness::settle_until;
use sip_message::generators::InDialogMethod;
use srtp::Suite;

use crate::scene::{ANSWER, OFFER};
use crate::sealed_keys::{secured, Canary};

/// Bob's 200 to an INFO states a key in its text: the trace has it stopped,
/// with its bytes sealed, and every message said to be sent is one that was;
/// the call's record says what ended it.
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
    scene.alice.receive("BYE").await.respond(200, "OK").await;
    scene.bob.receive("BYE").await.respond(200, "OK").await;
    assert!(info.try_expect(200).await.is_err(), "the answer is not sent");
    settle_until(|| !scene.b2bua.cdr_records().is_empty()).await;

    let lines = log.lines();
    let stating_it = |kind: &str| {
        let of = lines.iter().filter(|line| line.contains(kind) && line.contains("sealed:"));
        of.cloned().collect::<Vec<_>>()
    };
    assert_eq!(stating_it("sip.out"), Vec::<String>::new(), "nothing stating it was sent");
    let stopped = stating_it("sip.stopped");
    assert_eq!(stopped.len(), 1, "{stopped:?}");
    assert!(stopped[0].contains("SIP/2.0 200 OK"), "{stopped:?}");
    let cdrs = format!("{:?}", scene.b2bua.cdr_records());
    assert!(cdrs.contains("key-may-not-leave"), "{cdrs}");
    anchored.finish().await;
}
