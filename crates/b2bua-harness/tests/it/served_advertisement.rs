//! A back-to-back UA is the generating UA of every message it sends, so the
//! `Allow` and `Supported` it relays name only what it serves (RFC 3261 §20.5,
//! §20.37): the peer's methods less those this stack refuses, the peer's
//! option tags less those whose extension this stack withholds (`replaces`,
//! RFC 3891). What survives keeps the peer's order; a line left naming
//! nothing is not sent.

use b2bua_harness::B2buaScene;
use scenario_harness::callflow::{ANSWER_SDP, OFFER_SDP};
use sip_message::generators::InDialogMethod;
use sip_message::header::HeaderName;
use sip_message::{SipRequest, SipResponse};

fn request_lines(req: &SipRequest, name: HeaderName) -> Vec<String> {
    req.raw(name).map(str::to_string).collect()
}

fn response_lines(resp: &SipResponse, name: HeaderName) -> Vec<String> {
    resp.raw(name).map(str::to_string).collect()
}

/// The caller's INVITE and the callee's 2xx each advertise methods and an
/// extension the stack does not serve: each reaches the other party without
/// them, the rest in the order stated.
#[tokio::test(start_paused = true)]
async fn a_relayed_invite_and_its_2xx_name_only_what_the_stack_serves() {
    let s = B2buaScene::new("served-advertisement-invite").await;
    let mut call = s
        .alice
        .invite(&s.bob)
        .with_sdp(OFFER_SDP)
        .with_header("Allow", "INVITE, ACK, CANCEL, BYE, SUBSCRIBE, NOTIFY")
        .with_header("Supported", "replaces, norefersub")
        .through(s.b2bua.addr)
        .send()
        .await;

    let mut uas = s.bob.receive("INVITE").await;
    let invite = uas.request().clone();
    assert_eq!(request_lines(&invite, HeaderName::Allow), ["INVITE, ACK, CANCEL, BYE, NOTIFY"]);
    assert_eq!(request_lines(&invite, HeaderName::Supported), ["norefersub"]);

    uas.respond(200, "OK")
        .with_sdp(ANSWER_SDP)
        .with_header("Allow", "INVITE, ACK, CANCEL, BYE, SUBSCRIBE, PUBLISH, MESSAGE")
        .with_header("Supported", "replaces, histinfo")
        .await;
    let answer = call.expect(200).await;
    assert_eq!(response_lines(&answer, HeaderName::Allow), ["INVITE, ACK, CANCEL, BYE, MESSAGE"]);
    assert_eq!(response_lines(&answer, HeaderName::Supported), ["histinfo"]);

    let mut alice = call.ack().await;
    s.bob.receive("ACK").await;
    s.hangup(&mut alice).await;
    let _ = s.finish().await;
}

/// A relayed in-dialog request and its final carry the sender's lines
/// through: an unserved method and a withheld tag are dropped there too, and a
/// `Supported` that named only `replaces` is not sent at all.
#[tokio::test(start_paused = true)]
async fn a_relayed_in_dialog_request_and_its_final_name_only_what_the_stack_serves() {
    let s = B2buaScene::new("served-advertisement-in-dialog").await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER_SDP).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    call.expect(200).await;
    let mut alice = call.ack().await;
    s.bob.receive("ACK").await;

    let mut info = alice
        .send_request(InDialogMethod::Info)
        .with_header("Allow", "INVITE, ACK, BYE, SUBSCRIBE")
        .with_header("Supported", "replaces")
        .send()
        .await;
    let mut relayed = s.bob.receive("INFO").await;
    let request = relayed.request().clone();
    assert_eq!(request_lines(&request, HeaderName::Allow), ["INVITE, ACK, BYE"]);
    assert_eq!(request_lines(&request, HeaderName::Supported), Vec::<String>::new());

    relayed
        .respond(200, "OK")
        .with_header("Allow", "INVITE, BYE, PUBLISH, INFO")
        .with_header("Supported", "replaces")
        .await;
    let answer = info.expect(200).await;
    assert_eq!(response_lines(&answer, HeaderName::Allow), ["INVITE, BYE, INFO"]);
    assert_eq!(response_lines(&answer, HeaderName::Supported), Vec::<String>::new());

    s.hangup(&mut alice).await;
    let _ = s.finish().await;
}
