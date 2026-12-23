//! A reliable provisional settles a re-INVITE's target refresh as a 2xx does
//! (RFC 6141 §4.6, §4.7): the caller re-INVITEs from a new Contact offering
//! `100rel`, and the callee answers with a reliable 183 from a new Contact of
//! his own. Once the B2BUA relays that 183 reliably to the caller, her
//! target is her re-INVITE's Contact; once it takes the 183, his is the
//! 183's. The requests each party is sent before the re-INVITE's 2xx, the
//! relayed PRACK to the callee and the callee's INFO relayed to the caller,
//! name the new targets.
//!
//! A party moves by restating its Contact with a user part of its own
//! ([`moved`]) on the socket it already listens on, so every request reaches
//! it and its Request-URI alone tells the old target from the new.

use b2bua_harness::{settle_until, B2buaScene};
use scenario_harness::contact_form::ContactForm;
use scenario_harness::Agent;
use sip_message::generators::InDialogMethod;
use sip_message::header::RSeq;

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";
/// Each party's second description: its own session, the next version (RFC
/// 3264 §8).
const ALICE_REVISED: &str = "v=0\r\no=alice 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30001 RTP/AVP 0\r\n";
const BOB_REVISED: &str = "v=0\r\no=bob 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30000 RTP/AVP 0\r\n";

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
async fn a_reliable_183_to_a_reinvite_moves_the_target_of_both_legs() {
    let s = B2buaScene::new("target-refresh-reliable-183").await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    s.bob.receive("ACK").await;
    let mut bob_dialog = uas.dialog();

    moved(&s.alice);
    let mut reinvite = alice_dialog
        .send_request(InDialogMethod::Invite)
        .with_sdp(ALICE_REVISED)
        .with_header("Supported", "100rel")
        .send()
        .await;
    let mut re_uas = s.bob.receive("INVITE").await;
    moved(&s.bob);
    re_uas.respond(183, "Session Progress").reliable(1).with_sdp(BOB_REVISED).await;
    let progress = reinvite.expect(183).await;
    let rseq = progress.header::<RSeq>().expect("an RSeq").expect("a readable RSeq").value();
    let reinvite_cseq = progress.cseq().seq();

    let mut prack = alice_dialog
        .send_request(InDialogMethod::Prack)
        .with_rack(&format!("{rseq} {reinvite_cseq} INVITE"))
        .send()
        .await;
    let mut bob_prack = s.bob.receive("PRACK").await;
    let prack_target = bob_prack.request().request_uri().to_string();
    bob_prack.respond(200, "OK").await;
    prack.expect(200).await;

    let mut info = bob_dialog.request(InDialogMethod::Info, None).await;
    let mut alice_info = s.alice.receive("INFO").await;
    let info_target = alice_info.request().request_uri().to_string();
    alice_info.respond(200, "OK").await;
    info.expect(200).await;

    re_uas.respond(200, "OK").with_sdp(BOB_REVISED).await;
    reinvite.expect(200).await;
    alice_dialog.ack_for(reinvite_cseq, None).await;
    s.bob.receive("ACK").await;

    let mut bye = alice_dialog.bye().await;
    s.bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;

    settle_until(|| s.b2bua.cdr_records().len() == 1).await;
    assert_eq!(s.b2bua.cdr_records().len(), 1, "the call's CDR is written");
    assert_eq!(
        [prack_target, info_target],
        [moved_target(&s.bob), moved_target(&s.alice)],
        "the relayed PRACK names the callee's 183 Contact (RFC 6141 §4.7), the relayed INFO \
         the caller's re-INVITE Contact (§4.6)"
    );
    s.finish().await;
}
