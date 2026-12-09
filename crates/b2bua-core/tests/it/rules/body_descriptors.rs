//! A body a rule action takes whole from a received message keeps the lines
//! that message stated to describe it (RFC 3261 §20.11 / §20.12 / §20.15,
//! RFC 2045): every emitter states them beside the body, and a body keeps the
//! media type it was given.

use super::fixtures::*;
use super::*;
use b2bua_core::effects::OutboundBody;
use call::HostPort;

const SDP: &str = "v=0\r\no=b 1 1 IN IP4 10.0.0.2\r\ns=-\r\nc=IN IP4 10.0.0.2\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0\r\n";

/// The lines of the message the body was taken from: its role and framing,
/// beside lines that describe no body.
fn source_lines() -> Vec<sip_message::SipHeader> {
    [
        ("Content-Disposition", "session;handling=required"),
        ("MIME-Version", "1.0"),
        ("P-Vendor", "x"),
        ("Content-Type", "application/sdp"),
    ]
    .into_iter()
    .map(|(n, v)| sip_message::SipHeader {
        name: SipStr::from_static(n),
        value: SipStr::from_static(v),
    })
    .collect()
}

fn described() -> Body {
    Body::from_leg(SDP.as_bytes().to_vec(), "b-1").described_by(&source_lines())
}

/// Alice ↔ b-1, both dialogs confirmed, each INVITE answered 2xx and ACKed.
pub(super) fn bridged() -> call::Call {
    let mut call = test_call();
    call::testkit::stage_leg(&mut call.a_leg, LegState::Confirmed);
    call.a_leg.dialogs = vec![a_dialog(&call, "a-svc", DialogState::Confirmed)].into();
    call.a_leg.own_tag = Some("a-svc".into());
    *call.a_leg.invite_final_sent_mut() = Some(200);
    let mut leg = b_leg_pending();
    call::testkit::stage_leg(&mut leg, LegState::Confirmed);
    let mut dialled = call::testkit::own_invite(
        1,
        Some(call::SentRequest {
            branch: "z9hG4bKb1".into(),
            image: invite().image().to_vec(),
            destination: HostPort { host: "10.0.0.2".into(), port: 5070 },
        }),
    );
    dialled.invite.get_or_insert_with(Default::default).ack_branch = Some("z9hG4bKb1-ack".into());
    with_dialog(&mut leg, "b-tag").sent_invite = Some(dialled);
    call.b_legs = vec![leg];
    call
}

pub(super) fn sent_request(result: &HandlerResult, leg: &str) -> SipRequest {
    result
        .effects
        .outbound
        .iter()
        .filter(|e| e.leg_id.as_deref() == Some(leg))
        .find_map(|e| match &e.body {
            OutboundBody::Request(r) => Some(r.clone()),
            _ => None,
        })
        .expect("a request on the leg")
}

pub(super) fn values(req: &SipRequest, name: &str) -> Vec<String> {
    req.raw(HeaderName::from(name)).map(str::to_string).collect()
}

/// The lines describing the body ride, those describing nothing do not, and
/// the body's own media type is stated once.
fn assert_described(req: &SipRequest) {
    assert_eq!(values(req, "Content-Disposition"), ["session;handling=required"]);
    assert_eq!(values(req, "MIME-Version"), ["1.0"]);
    assert!(values(req, "P-Vendor").is_empty(), "a line describing no body stays behind");
    assert_eq!(values(req, "Content-Type"), ["application/sdp"]);
}

#[test]
fn a_reinvite_states_the_lines_describing_the_body_it_carries() {
    let action = RuleAction::SendReinvite {
        leg_id: "a".into(),
        body: Some(described()),
        add_headers: vec![],
        retry_refused: false,
    };
    assert_described(&sent_request(&execute_on(&bridged(), &[action]), "a"));
}

#[test]
fn an_ack_states_the_lines_describing_the_answer_it_carries() {
    let action = RuleAction::AckLeg { leg_id: "b-1".into(), body: Some(described()) };
    assert_described(&sent_request(&execute_on(&bridged(), &[action]), "b-1"));
}

#[test]
fn an_in_dialog_request_states_the_lines_describing_its_body() {
    let action = RuleAction::SendRequestToLeg {
        leg_id: "b-1".into(),
        method: "INFO".into(),
        body: Some(described()),
        headers: vec![],
    };
    assert_described(&sent_request(&execute_on(&bridged(), &[action]), "b-1"));
}

/// A line the action states itself is the action's: the body's own does not
/// compete with it.
#[test]
fn a_stated_line_outranks_the_bodys_own() {
    let action = RuleAction::SendRequestToLeg {
        leg_id: "b-1".into(),
        method: "INFO".into(),
        body: Some(described()),
        headers: vec![("Content-Disposition".into(), "render".into())],
    };
    let req = sent_request(&execute_on(&bridged(), &[action]), "b-1");
    assert_eq!(values(&req, "Content-Disposition"), ["render"]);
}

/// A re-INVITE carries its body under the media type the body was given.
#[test]
fn a_reinvite_keeps_the_bodys_own_media_type() {
    let body = Body::new(b"<x/>".to_vec(), Some("application/xml".into()), BodyAuthor::Stack);
    let action = RuleAction::SendReinvite {
        leg_id: "b-1".into(),
        body: Some(body),
        add_headers: vec![],
        retry_refused: false,
    };
    let req = sent_request(&execute_on(&bridged(), &[action]), "b-1");
    assert_eq!(values(&req, "Content-Type"), ["application/xml"]);
}

/// A message sending no body states nothing about one.
#[test]
fn no_body_no_description() {
    let empty = Body::from_leg(Vec::new(), "b-1").described_by(&source_lines());
    let action = RuleAction::SendReinvite {
        leg_id: "a".into(),
        body: Some(empty),
        add_headers: vec![],
        retry_refused: false,
    };
    let req = sent_request(&execute_on(&bridged(), &[action]), "a");
    for name in ["Content-Disposition", "MIME-Version", "Content-Type"] {
        assert!(values(&req, name).is_empty(), "no {name}");
    }
}
