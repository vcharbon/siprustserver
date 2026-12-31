use std::net::SocketAddr;

use call::{Call, TxnKind};
use sip_message::parser::custom::CustomParser;
use sip_message::{SipMessage, SipParser, SipRequest, SipResponse};

use super::{callee_requested, callee_responded_inside};
use crate::anchor::early::{self, attached, EarlyKey, Provisional};
use crate::anchor::tests::anchored;
use crate::anchor::{anchor_of, set_anchor, Direction, PartyAddress, Statement};
use crate::effects::{OutboundBody, OutboundSipEffect, OutboundTxnMode, Provenance};

const CALLEE: &str = "b-1";

fn at(host: &str) -> Statement {
    let rtp = SocketAddr::new(host.parse().unwrap(), 5004);
    let far = PartyAddress::At { rtp, rtcp: Some(SocketAddr::new(rtp.ip(), 5005)) };
    Statement { far: Some(far), direction: Direction::SendRecv, rtcp_mux: false, key: None }
}

/// An anchored call whose callee leg has two early dialogs: `a`, which
/// claims early media (`sendrecv`), and `b`, which stated later and claims
/// nothing; `a` is attached.
fn forked() -> Call {
    let mut call = anchored();
    let mut anchor = anchor_of(&call).unwrap();
    let claim =
        Provisional { stated: Some(at("198.51.100.20")), early_media: Some(Direction::SendRecv) };
    early::provisional(&mut anchor, &EarlyKey::new(CALLEE, "a"), claim);
    let later = Provisional { stated: Some(at("198.51.100.21")), early_media: None };
    early::provisional(&mut anchor, &EarlyKey::new(CALLEE, "b"), later);
    set_anchor(&mut call, &anchor);
    call
}

fn attached_tag(call: &Call) -> Option<String> {
    attached(&anchor_of(call).unwrap()).map(|d| d.dialog.tag.clone())
}

#[expect(clippy::disallowed_methods, reason = "test support: a fixture the test built")]
fn parsed(raw: &str) -> SipMessage {
    CustomParser::built().parse(raw.as_bytes()).unwrap()
}

/// The callee's UPDATE in its early dialog `tag`, stating `P-Early-Media:
/// early_media`, no description.
fn update(tag: &str, early_media: &str) -> SipRequest {
    let raw = format!(
        "UPDATE sip:alice@192.0.2.10:5060 SIP/2.0\r\n\
         Via: SIP/2.0/UDP 198.51.100.20:5060;branch=z9hG4bK-update-{tag}\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:bob@example.com>;tag={tag}\r\n\
         To: <sip:alice@example.com>;tag=alicetag\r\n\
         Call-ID: anchor@10.0.0.9\r\n\
         CSeq: 1 UPDATE\r\n\
         Contact: <sip:bob@198.51.100.20:5060>\r\n\
         P-Early-Media: {early_media}\r\n\
         Content-Length: 0\r\n\r\n"
    );
    match parsed(&raw) {
        SipMessage::Request(r) => r,
        SipMessage::Response(_) => panic!("expected a request"),
    }
}

/// The callee's 200 in its early dialog `tag` to the caller's `method`,
/// stating `P-Early-Media: early_media`, no description.
fn ok_to(method: &str, tag: &str, early_media: &str) -> SipResponse {
    let raw = format!(
        "SIP/2.0 200 OK\r\n\
         Via: SIP/2.0/UDP 203.0.113.1:5060;branch=z9hG4bK-{method}-{tag}\r\n\
         From: <sip:alice@example.com>;tag=alicetag\r\n\
         To: <sip:bob@example.com>;tag={tag}\r\n\
         Call-ID: anchor@10.0.0.9\r\n\
         CSeq: 2 {method}\r\n\
         P-Early-Media: {early_media}\r\n\
         Content-Length: 0\r\n\r\n"
    );
    match parsed(&raw) {
        SipMessage::Response(r) => r,
        SipMessage::Request(_) => panic!("expected a response"),
    }
}

/// What a turn sends that relays `req`, from `leg`, to the caller.
fn relaying(req: &SipRequest, leg: &str) -> Vec<OutboundSipEffect> {
    vec![OutboundSipEffect {
        body: OutboundBody::Request(req.clone()),
        mode: OutboundTxnMode::NewClient(TxnKind::NonInvite),
        destination: ("10.0.0.9".into(), 5060),
        label: "relay".into(),
        leg_id: Some("a".into()),
        provenance: Provenance::Authored,
        from_leg: Some(leg.into()),
    }]
}

/// `call` once the callee's `req`, from `CALLEE`, was relayed.
fn relayed(call: &mut Call, req: &SipRequest) {
    callee_requested(call, CALLEE, req, &relaying(req, CALLEE));
}

/// RFC 5009 §8: the callee's UPDATE inside an early dialog, relayed,
/// states that dialog's early media, as a provisional does.
#[test]
fn the_callees_update_states_and_withdraws_a_claim() {
    let mut call = forked();
    relayed(&mut call, &update("b", "sendonly"));
    assert_eq!(attached_tag(&call).as_deref(), Some("b"), "b claims later");
    relayed(&mut call, &update("b", "inactive"));
    assert_eq!(attached_tag(&call).as_deref(), Some("a"), "b withdrew, a's claim stands");
}

#[test]
fn an_update_in_a_dialog_the_table_does_not_track_changes_nothing() {
    let mut call = forked();
    let before = anchor_of(&call);
    relayed(&mut call, &update("c", "sendrecv"));
    let other = update("b", "sendrecv");
    callee_requested(&mut call, "b-2", &other, &relaying(&other, "b-2"));
    assert_eq!(anchor_of(&call), before);
}

/// An UPDATE the turn does not relay (refused, or held) states nothing.
#[test]
fn an_update_not_relayed_states_nothing() {
    let mut call = forked();
    let before = anchor_of(&call);
    callee_requested(&mut call, CALLEE, &update("b", "sendonly"), &[]);
    let req = update("b", "sendonly");
    callee_requested(&mut call, CALLEE, &req, &relaying(&req, "b-2"));
    assert_eq!(anchor_of(&call), before);
}

#[test]
fn the_callees_2xx_to_a_prack_or_an_update_states_its_dialogs_early_media() {
    for method in ["PRACK", "UPDATE"] {
        let mut call = forked();
        callee_responded_inside(&mut call, CALLEE, &ok_to(method, "b", "sendrecv"));
        assert_eq!(attached_tag(&call).as_deref(), Some("b"), "{method}");
    }
}

#[test]
fn a_2xx_to_another_request_changes_nothing() {
    let mut call = forked();
    let before = anchor_of(&call);
    callee_responded_inside(&mut call, CALLEE, &ok_to("INFO", "b", "sendrecv"));
    assert_eq!(anchor_of(&call), before);
}
