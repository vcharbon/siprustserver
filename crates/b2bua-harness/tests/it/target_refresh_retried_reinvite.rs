//! A re-INVITE this stack sends again after a refusal for now (ADR-0075)
//! leaves toward the dialog's remote target as it stands when it leaves, not
//! the one its first send named (RFC 3261 §12.2.1.1): a target refresh
//! settled in the wait moves it (§12.2.1.2).
//!
//! The re-INVITE is the resync `promote-pem-to-200` sends the caller; she
//! refuses it 500 with `Retry-After: 1`. In the wait the callee's bodiless
//! UPDATE is relayed to her, and her 2xx to it names a new Contact
//! ([`moved`]) on the socket she already listens on, so the retry reaches her
//! and its Request-URI alone tells the old target from the new.

use b2bua_harness::{hangup, settle_until, B2buaScene, B2buaSut};
use call::features::RelayFirst18xStrategy;
use scenario_harness::contact_form::ContactForm;
use scenario_harness::Agent;
use sip_message::generators::InDialogMethod;

use crate::common::reinvite_retry::retry_after;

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

#[tokio::test(start_paused = true)]
async fn a_retried_reinvite_names_the_target_a_refresh_moved_in_its_wait() {
    let s = B2buaScene::with_b2bua("target-refresh-retried-reinvite", |bob_port| {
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
    let mut alice_dialog = call.ack().await;
    uas.respond(200, "OK").with_sdp(FINAL_DIFF).await;
    s.bob.receive("ACK").await;
    let mut bob_dialog = uas.dialog();

    let mut resync = s.alice.receive("INVITE").await;
    retry_after(&mut resync, &s.alice, 1).await;

    let mut update = bob_dialog.request(InDialogMethod::Update, None).await;
    let mut alice_update = s.alice.receive("UPDATE").await;
    moved(&s.alice);
    alice_update.respond(200, "OK").await;
    update.expect(200).await;

    let mut retry = s.alice.receive("INVITE").await;
    assert_eq!(retry.request().body(), resync.request().body(), "the resync leaves again");
    let retry_target = retry.request().request_uri().to_string();
    retry.respond(200, "OK").with_sdp(OFFER).await;
    s.alice.receive("ACK").await;

    hangup(&mut alice_dialog, &s.bob).await;
    settle_until(|| s.b2bua.cdr_records().len() == 1).await;
    assert_eq!(s.b2bua.cdr_records().len(), 1, "the call's CDR is written");
    assert_eq!(
        retry_target,
        moved_target(&s.alice),
        "the retried re-INVITE names the Contact of the caller's 2xx to the UPDATE (RFC 3261 \
         §12.2.1.2)"
    );
    s.finish().await;
}
