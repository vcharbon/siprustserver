//! A 2xx to a re-INVITE this stack sent on its own account, which the rule
//! taking it holds for an answer another leg will bring: the stack owes its
//! ACK (RFC 3261 §13.2.2.4) whether or not that answer comes, so the peer's
//! BYE draws it first, answering the 2xx's offer with every stream rejected
//! (RFC 3264 §6).

use super::fixtures::*;
use super::*;
use b2bua_core::effects::OutboundBody;
use sip_message::generators::{generate_response, GenerateResponseOpts};
use sip_message::header::CSeq;

/// The offerless re-INVITE this stack sent bob on its own account, CSeq 3.
const OFFERLESS_REINVITE: &str = "INVITE sip:bob@10.0.0.2:5070 SIP/2.0\r\n\
Via: SIP/2.0/UDP 127.0.0.1:5080;branch=z9hG4bK-solicit\r\n\
From: <sip:svc@10.0.0.9>;tag=svc\r\nTo: <sip:bob@10.0.0.2>;tag=bobtag\r\n\
Call-ID: b-1@svc\r\nCSeq: 3 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:svc@10.0.0.9>\r\n\
Content-Length: 0\r\n\r\n";

/// bob's offer in his 2xx to that re-INVITE.
const BOBS_OFFER: &str =
    "v=0\r\no=bob 1 2 IN IP4 10.0.0.2\r\ns=-\r\nc=IN IP4 10.0.0.2\r\nt=0 0\r\nm=audio 5000 RTP/AVP 0\r\n";

/// The call with bob's confirmed leg `b-1` holding that re-INVITE, no final
/// to it yet.
fn bob_solicited() -> call::Call {
    let mut call = test_call();
    confirm_a(&mut call);
    let mut b = b_leg_pending();
    call::testkit::stage_leg(&mut b, LegState::Confirmed);
    let destination = call::HostPort { host: "10.0.0.2".into(), port: 5070 };
    let image = OFFERLESS_REINVITE.as_bytes().to_vec();
    let sent = call::SentRequest { branch: "z9hG4bK-solicit".into(), image, destination };
    let reinvite = call::RequestRecord::own("INVITE", 3, sent, 32_000, call::DialogUsage::Session);
    with_dialog(&mut b, "bobtag").sent_invite = Some(reinvite);
    call::helpers::add_b_leg(&mut call, b);
    call
}

/// bob's in-dialog request `method` on that dialog, numbered `cseq`.
fn bobs(method: Method, cseq: u32) -> sip_message::SipRequest {
    let req = in_dialog_request(method.clone());
    let from = req.from().clone().with_tag("bobtag");
    let to = req.to().clone().with_tag("svc");
    req.thaw()
        .set(from)
        .set(to)
        .set(CSeq::new(cseq, method))
        .freeze()
        .expect("bob's request is complete")
}

/// bob's 200 to the re-INVITE, his offer in it.
fn bobs_offering_200() -> sip_message::SipResponse {
    let req = in_dialog_request(Method::Invite);
    let from = req.from().clone().with_tag("svc");
    let to = req.to().clone().with_tag("bobtag");
    let reinvite = req
        .thaw()
        .set(from)
        .set(to)
        .set(CSeq::new(3, Method::Invite))
        .freeze()
        .expect("the re-INVITE is complete");
    let opts = GenerateResponseOpts {
        body: BOBS_OFFER.as_bytes().to_vec(),
        content_type: Some(sip_message::header::MediaType::new("application/sdp")),
        ..GenerateResponseOpts::default()
    };
    generate_response(&reinvite, 200, "OK", &opts).expect("a 200")
}

/// One turn on `b-1` of `actions` over `message`: the call after it and
/// what it sent, as method or status and body.
fn turn(
    call: &call::Call,
    message: SipMessage,
    actions: &[RuleAction],
) -> (call::Call, Vec<(String, String)>) {
    let event = CallEvent::sip(message, "10.0.0.2:5070".parse().unwrap());
    let result = execute_from_b1(call, &event, actions);
    let wire = result
        .effects
        .outbound
        .iter()
        .map(|e| match &e.body {
            OutboundBody::Request(r) => {
                let body = String::from_utf8_lossy(r.body()).to_string();
                (r.method().as_str().to_string(), body)
            }
            OutboundBody::Response(r) => {
                (format!("{} {}", r.status(), r.cseq().method()), String::new())
            }
            other => (format!("{other:?}"), String::new()),
        })
        .collect();
    (result.call, wire)
}

/// The rule taking bob's offering 2xx holds it; the call then ends on this
/// stack's side: the BYE destroying bob's leg leaves behind the ACK of his 2xx,
/// rejecting his offer.
#[test]
fn a_held_own_reinvite_2xx_is_acked_ahead_of_this_stacks_bye() {
    let (held, _) = turn(&bob_solicited(), SipMessage::Response(bobs_offering_200()), &[]);
    let result =
        execute_on(&held, &[RuleAction::DestroyLeg { leg_id: "b-1".into(), headers: vec![] }]);
    let sent: Vec<(String, String)> = result
        .effects
        .outbound
        .iter()
        .filter_map(|e| match &e.body {
            OutboundBody::Request(r) => Some((
                r.method().as_str().to_string(),
                String::from_utf8_lossy(r.body()).to_string(),
            )),
            _ => None,
        })
        .collect();
    let methods: Vec<&str> = sent.iter().map(|(m, _)| m.as_str()).collect();
    assert_eq!(methods, ["ACK", "BYE"], "the ACK of bob's 2xx leaves ahead of the BYE");
    assert!(sent[0].1.contains("m=audio 0 "), "his offer answered, rejected: {}", sent[0].1);
}

/// The rule taking bob's offering 2xx ends his leg in the same turn, with no
/// ACK of its own: the ACK of that 2xx leaves ahead of the BYE, rejecting his
/// offer.
#[test]
fn an_own_reinvite_2xx_whose_turn_ends_the_leg_is_acked_ahead_of_the_bye() {
    let destroy = [RuleAction::DestroyLeg { leg_id: "b-1".into(), headers: vec![] }];
    let (_, wire) = turn(&bob_solicited(), SipMessage::Response(bobs_offering_200()), &destroy);
    let methods: Vec<&str> = wire.iter().map(|(m, _)| m.as_str()).collect();
    assert_eq!(methods, ["ACK", "BYE"], "the ACK of bob's 2xx leaves ahead of the BYE");
    assert!(wire[0].1.contains("m=audio 0 "), "his offer answered, rejected: {}", wire[0].1);
}

/// The rule taking bob's offering 2xx holds it, sending nothing; his BYE
/// then draws this stack's ACK of it before the 200, rejecting his offer.
#[test]
fn a_held_own_reinvite_2xx_is_acked_before_the_peers_bye_is_answered() {
    let (held, sent) = turn(&bob_solicited(), SipMessage::Response(bobs_offering_200()), &[]);
    assert!(sent.is_empty(), "the rule holding the 2xx sends nothing: {sent:?}");
    let actions = [
        RuleAction::Respond { status: 200, reason: "OK".into(), body: vec![], content_type: None },
        RuleAction::TerminateLeg { leg_id: "b-1".into(), end: LegEnd::PeerByeAnswered },
    ];
    let (_, wire) = turn(&held, SipMessage::Request(bobs(Method::Bye, 4)), &actions);
    let methods: Vec<&str> = wire.iter().map(|(m, _)| m.as_str()).collect();
    assert_eq!(methods, ["ACK", "200 BYE"], "the ACK of bob's 2xx leaves before the 200");
    assert!(wire[0].1.contains("m=audio 0 "), "his offer answered, rejected: {}", wire[0].1);
}
