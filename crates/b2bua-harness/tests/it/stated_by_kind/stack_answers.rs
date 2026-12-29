//! Statements by message kind on the answers the stack builds itself in a
//! call: the 200 to a BYE, the 489 to a SUBSCRIBE (no event package is served,
//! RFC 6665 §4.2.1.2) and the 405 to a method it carries in no dialog (RFC
//! 3261 §8.2.1). A response kind names the answers to any method received in
//! a call but ACK and CANCEL.

use b2bua::decision::RouteDecision;
use call::features::StatedHeaders;
use call::message_kind::{Face, MessageKind, RequestKind, Statuses};
use scenario_harness::{Agent, Dialog, Inbound};
use sip_message::generators::{
    generate_out_of_dialog_request, GenerateOutOfDialogRequestOpts, OutOfDialogMethod,
};
use sip_message::header::{self, Uri, Via};
use sip_message::{SipHeader, SipMessage, SipResponse, SipStr};

use super::{nth, scene, sent, statement};

fn finals_to(method: &str) -> MessageKind {
    MessageKind::Response { to: RequestKind::Method(method.into()), statuses: Statuses::Finals }
}

/// `X-Refused` on the finals toward the caller to a SUBSCRIBE and to a
/// PUBLISH, each value its own.
fn refusals_stated(route: &mut RouteDecision) {
    let stated = StatedHeaders {
        by_kind: vec![
            statement(finals_to("SUBSCRIBE"), Some(Face::Originator), "X-Refused", "subscribe"),
            statement(finals_to("PUBLISH"), Some(Face::Originator), "X-Refused", "publish"),
        ],
        ..StatedHeaders::default()
    };
    route.features.stated_headers = Some(stated);
}

fn uri(text: &str) -> Uri {
    Uri::parse(&SipStr::owned(text)).expect("readable URI")
}

fn line(name: &'static str, value: &'static str) -> SipHeader {
    SipHeader { name: SipStr::from_static(name), value: SipStr::from_static(value) }
}

/// The caller's request of `method`, one the stack carries in no dialog, sent
/// in her `dialog` of `call_id` to its `remote_target` (RFC 3261 §12.2.1.1)
/// numbered next in it; the final it draws.
async fn refused(
    alice: &Agent,
    dialog: &mut Dialog,
    call_id: &str,
    remote_target: &str,
    b2bua: std::net::SocketAddr,
    method: OutOfDialogMethod,
) -> SipResponse {
    let cseq = dialog.local_cseq() + 1;
    let branch = format!("z9hG4bK-refused-{cseq}");
    let request = generate_out_of_dialog_request(
        method,
        &GenerateOutOfDialogRequestOpts {
            request_uri: Some(uri(remote_target)),
            call_id: call_id.to_string(),
            from: Some(
                header::From::from_uri(uri(&format!("sip:alice@{}", alice.addr().ip())))
                    .with_tag(SipStr::owned(dialog.local_tag())),
            ),
            to: Some(
                header::To::from_uri(uri(&format!("sip:bob@{}", b2bua.ip())))
                    .with_tag(SipStr::owned(dialog.remote_tag())),
            ),
            cseq,
            via: Some(
                Via::udp(alice.addr().ip().to_string(), alice.addr().port())
                    .with_branch(SipStr::owned(&branch)),
            ),
            contact: Some(header::Contact::from_uri(uri(&format!("sip:alice@{}", alice.addr())))),
            max_forwards: Some(70),
            body: Vec::new(),
            content_type: None,
            extra_headers: vec![line("Event", "dialog"), line("Expires", "600")],
        },
    )
    .expect("a request of the method");
    dialog.set_local_cseq(cseq);
    let wire = sip_message::serializer::serialize(&SipMessage::Request(request));
    alice.try_send_datagram(&wire, b2bua).await.expect("the request leaves");
    match alice.recv_any().await.expect("the request draws its final") {
        Inbound::Response(r) => *r,
        Inbound::Request(r) => panic!("alice expected a final, got {}", r.request().method()),
    }
}

fn refusal_of(answer: &SipResponse) -> Vec<String> {
    answer.raw(sip_message::HeaderName::from("X-Refused")).map(str::to_string).collect()
}

/// The 489 the stack answers the caller's SUBSCRIBE with and the 405 it
/// answers her PUBLISH with each carry the statement for their method's
/// finals.
#[tokio::test(start_paused = true)]
async fn a_statement_for_the_finals_to_a_method_rides_the_stacks_own_refusal() {
    let s = scene("stated-by-kind-stack-refusals", refusals_stated).await;
    let mut call = s.alice.invite(&s.bob).with_sdp(super::OFFER).through(s.b2bua.addr).send().await;
    let call_id = call.call_id();
    s.bob.receive("INVITE").await.respond(200, "OK").with_sdp(super::ANSWER).await;
    let answer = call.expect(200).await;
    let remote_target = answer
        .contacts()
        .as_slice()
        .first()
        .map(|c| c.uri().to_string())
        .expect("the 2xx carries a Contact");
    let mut dialog = call.ack().await;
    s.bob.receive("ACK").await;

    let b2bua = s.b2bua.addr;
    let target = remote_target.as_str();
    let subscribe =
        refused(&s.alice, &mut dialog, &call_id, target, b2bua, OutOfDialogMethod::Subscribe).await;
    assert_eq!(subscribe.status(), 489);
    assert_eq!(refusal_of(&subscribe), ["subscribe"]);
    let publish =
        refused(&s.alice, &mut dialog, &call_id, target, b2bua, OutOfDialogMethod::Publish).await;
    assert_eq!(publish.status(), 405);
    assert_eq!(refusal_of(&publish), ["publish"]);
    s.hangup(&mut dialog).await;
    s.finish().await;
}

/// A free header and an `Accept` stated for the finals to a BYE toward the
/// caller.
fn bye_answer_stated(route: &mut RouteDecision) {
    let mut answer = statement(finals_to("BYE"), Some(Face::Originator), "X-Bye-Answer", "ok");
    answer.headers.insert("Accept".into(), b2bua::decision::HeaderUpdate::line("text/plain"));
    let stated = StatedHeaders { by_kind: vec![answer], ..StatedHeaders::default() };
    route.features.stated_headers = Some(stated);
}

/// The 200 the stack answers the caller's BYE with carries the free header;
/// the `Accept` it states is a capability advertisement, which a statement
/// restates on no message once it is minted
/// (`sip_message::header::Restatement::AtMint`), so that 200 carries none and
/// the statement is reported.
#[tokio::test(start_paused = true)]
async fn a_statement_for_the_finals_to_a_bye_rides_the_stacks_own_200() {
    let mut s = scene("stated-by-kind-bye-answer", bye_answer_stated).await;
    let mut dialog = s.establish().await;
    s.hangup(&mut dialog).await;
    let defects = s.b2bua.take_model_violations();
    let (b2bua, alice, bob) = (s.b2bua.addr, s.alice.addr(), s.bob.addr());
    let report = s.finish().await;
    let to_alice = sent(&report, b2bua, alice);
    let answer = nth(&to_alice, "SIP/2.0 200 ", "BYE", 0);
    assert_eq!(answer.lines("X-Bye-Answer"), ["ok"]);
    assert!(answer.lines("Accept").is_empty(), "{}", answer.what());
    assert_eq!(defects.len(), 1, "one report for the call");
    let reported = defects[0].lines().next().unwrap_or_default();
    assert!(reported.contains("stated header: Accept "), "{reported}");
    for m in sent(&report, b2bua, bob) {
        assert!(m.lines("X-Bye-Answer").is_empty(), "toward the called party: {}", m.what());
    }
}
