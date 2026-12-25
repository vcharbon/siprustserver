//! A target refresh this stack sends moves the remote target of the dialog it
//! rides to the Contact of the 2xx it takes (RFC 3261 §12.2.1.2, RFC 6141
//! §4.7): the ACK it sends for that 2xx and every later in-dialog request on
//! the leg name the new target as their Request-URI (§12.2.1.1). The refresh
//! here is the re-INVITE `promote-pem-to-200` sends the caller when the
//! callee's answer differs from the early media it promoted.
//!
//! The caller moves by restating its Contact with a user part of its own
//! ([`moved`]) on the socket it already listens on, so every request reaches
//! it and its Request-URI alone tells the old target from the new.

use b2bua_harness::{settle_until, B2buaScene, B2buaSut};
use call::features::RelayFirst18xStrategy;
use scenario_harness::contact_form::ContactForm;
use scenario_harness::Agent;

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
const EARLY: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
/// The callee's answer, a later version of the early media the caller was
/// given (RFC 3264 §8): the promoted caller is re-INVITEd with it.
const FINAL_DIFF: &str = "v=0\r\no=bob 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";

/// The user-part parameter a moved party's Contact carries.
const MOVED: &str = "moved=1";

/// `agent` states its Contact as `sip:<name>;moved=1@<its socket>` on every
/// message it sends from now on.
fn moved(agent: &Agent) {
    agent.contact_in(ContactForm { user_param: Some(MOVED.into()), ..ContactForm::default() });
}

/// The remote target `agent`'s Contact names once [`moved`].
fn moved_target(agent: &Agent) -> String {
    agent.contact_uri_in(&ContactForm { user_param: Some(MOVED.into()), ..ContactForm::default() })
}

/// The caller's 2xx to the re-INVITE the stack sends her names a new Contact.
/// The stack's ACK of that 2xx and the callee's later BYE reach her there.
#[tokio::test(start_paused = true)]
async fn the_caller_2xx_to_an_own_reinvite_moves_the_target_of_the_caller_leg() {
    let s = B2buaScene::with_b2bua("target-refresh-own-reinvite", |bob_port| {
        B2buaSut::route_all_to_with_18x(
            "127.0.0.1",
            bob_port,
            RelayFirst18xStrategy::PromotePemTo200,
        )
    })
    .await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(183, "Session Progress")
        .with_header("P-Early-Media", "sendrecv")
        .with_sdp(EARLY)
        .await;
    call.expect(200).await;
    let _alice_dialog = call.ack().await;
    uas.respond(200, "OK").with_sdp(FINAL_DIFF).await;
    s.bob.receive("ACK").await;
    let mut bob_dialog = uas.dialog();

    let mut resync = s.alice.receive("INVITE").await;
    moved(&s.alice);
    resync.respond(200, "OK").with_sdp(OFFER).await;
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
