//! Where the ACK of a refused re-INVITE goes on the dialog the final names
//! (RFC 3261 §12.2.1.1, §17.1.1.3): among several dialogs of the leg, on a
//! dialog with no route, and to a re-INVITE this stack sent again from its
//! record.

use call::model::HostPort;
use call::{InviteExchange, RequestRecord, SentRequest, TimerKey, TimerType};
use sip_message::SipRequest;

use super::*;

/// The route set of a fork the leg let go.
const FORKED: [&str; 1] = ["<sip:192.0.2.70:5066;lr>"];

/// The final's tags name its dialog, not the first the leg holds.
#[test]
fn a_reinvite_is_acked_on_the_dialog_its_final_names() {
    let mut call = call_with_an_ended_dial();
    let mut fork = Dialog::new("w1-tag", "fork-tag", DialogState::Retired, i64::from(DIAL));
    fork.route_set = FORKED.map(String::from).to_vec();
    let mut answered =
        Dialog::new("w1-tag", "caroltag", DialogState::Confirmed, i64::from(REINVITE));
    answered.route_set = LOOSE.map(String::from).to_vec();
    call::helpers::update_leg(&mut call, "c-1", |l| {
        l.dialogs.insert(fork);
        l.dialogs.insert(answered);
    });
    assert_eq!(
        ack_path(Front::Standalone, call, LEGS[1], (THIS, REINVITE)),
        (CALLEE_URI.into(), LOOSE.map(String::from).to_vec(), at(("192.0.2.50", 5062)))
    );
}

/// With no route and no front proxy, the INVITE went to its Request-URI's
/// host and port, wherever the dialog's target is by now.
#[test]
fn a_reinvite_on_no_route_is_acked_at_its_request_uri() {
    let call = call_with_a_dialog("c-1", DialogState::Confirmed, &[]);
    assert_eq!(
        ack_path(Front::Standalone, call, LEGS[1], (THIS, REINVITE)),
        (CALLEE_URI.into(), Vec::new(), at(("192.0.2.3", 5070)))
    );
}

/// The own re-INVITE of `c-1` numbered [`REINVITE`] as it left on a strict
/// route set, its target the last route.
const LEFT: &str = "INVITE sip:192.0.2.60:5064 SIP/2.0\r\n\
    Via: SIP/2.0/UDP 127.0.0.1:5091;branch=z9hG4bKfirst\r\n\
    Route: <sip:192.0.2.51;lr>\r\n\
    Route: <sip:carol@192.0.2.99>\r\n\
    Max-Forwards: 70\r\n\
    From: <sip:svc@127.0.0.2>;tag=w1-tag\r\n\
    To: <sip:carol@192.0.2.3>;tag=caroltag\r\n\
    Call-ID: c-1-call-id\r\n\
    CSeq: 2 INVITE\r\n\
    Contact: <sip:svc@127.0.0.1:5091>\r\n\
    Content-Length: 0\r\n\r\n";

/// The Request-URI and the Route rows of `req`.
fn stated(req: &SipRequest) -> (String, Vec<String>) {
    let routes = req.raw(HeaderName::Route).map(str::to_string).collect();
    (req.request_uri().text().into_owned(), routes)
}

/// A re-INVITE sent again from its record on a strict route set (RFC 3261
/// §12.2.1.1), refused with no transaction of it left here, is ACKed on the
/// Request-URI, the routes and the next hop it had.
#[test]
fn a_reinvite_sent_again_on_a_strict_route_set_is_acked_as_it_left() {
    let mut call = call_with_a_dialog(
        "c-1",
        DialogState::Confirmed,
        &["<sip:192.0.2.60:5064>", "<sip:192.0.2.51;lr>"],
    );
    let sent = SentRequest {
        branch: "z9hG4bKfirst".into(),
        image: LEFT.as_bytes().to_vec(),
        destination: HostPort { host: "192.0.2.60".into(), port: 5064 },
    };
    let kept = RequestRecord {
        invite: Some(InviteExchange { retries_left: 1, ..Default::default() }),
        ..call::testkit::own_invite(i64::from(REINVITE), Some(sent))
    };
    call::helpers::update_leg(&mut call, "c-1", |l| {
        if let Some(d) = l.dialogs.confirmed_mut() {
            d.retry_waits = Some(Box::new(kept));
        }
    });
    let due = CallEvent::Timer {
        key: TimerKey::leg(TimerType::ReinviteRetry, "c-1"),
        generation: 1,
        call_ref: call.call_ref.clone(),
        incarnation: None,
    };
    let sent_again = turn_on(call, &due, false);
    let [invite] = sent_again.effects.outbound.as_slice() else {
        panic!("the re-INVITE leaves again: {:?}", sent_again.effects.outbound)
    };
    let OutboundBody::Request(req) = &invite.body else { panic!("a request") };
    let raw = format!(
        "SIP/2.0 488 Not Acceptable Here\r\nVia: {}\r\nFrom: <sip:svc@127.0.0.2>;tag=w1-tag\r\n\
         To: <sip:carol@192.0.2.3>;tag=caroltag\r\nCall-ID: c-1-call-id\r\nCSeq: {} INVITE\r\n\
         Content-Length: 0\r\n\r\n",
        req.top_via().to_wire(),
        req.cseq().seq()
    );
    let refusal = CallEvent::sip(CustomParser::new().parse(raw.as_bytes()).expect("a 488"), src());
    let result = turn_on(sent_again.call, &refusal, false);
    let [answer] = result.effects.unheld.as_slice() else {
        panic!("one unheld answer: {:?}", result.effects.unheld)
    };
    let OutboundBody::Request(ack) = &answer.ack.body else { panic!("a request") };
    assert_eq!(stated(ack), stated(req), "the ACK takes the INVITE's path");
    assert_eq!(answer.ack.destination, invite.destination, "and its next hop");
}
