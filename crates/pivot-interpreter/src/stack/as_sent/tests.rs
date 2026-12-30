use sip_message::{SipMessage, SipParser, SipRequest};
use sip_template::TemplateHeader;

use super::super::tests::{calling, reliable, ringing, stack};
use super::super::*;
use super::*;

/// The books composing `message` left on `composed` are the ones `before`
/// holds once it learned `message` as sent.
fn assert_same_books(composed: &LegStack, before: LegStack, message: &SipMessage) {
    let mut read_back = composed.clone();
    read_back.unlearn(before);
    read_back.learn_sent(message);
    assert_eq!(format!("{read_back:#?}"), format!("{composed:#?}"));
}

fn sends(leg: &mut LegStack, compose: impl FnOnce(&mut LegStack) -> SipRequest) -> SipRequest {
    let before = leg.clone();
    let request = compose(leg);
    assert_same_books(leg, before, &SipMessage::Request(request.clone()));
    request
}

fn answers(leg: &mut LegStack, status: u16, headers: &[TemplateHeader]) -> SipResponse {
    let before = leg.clone();
    let answer = Answer { status, reason: "R", cseq_method: None, early_tag: None };
    let response = leg.respond(&answer, headers, Vec::new(), None).expect("an answer");
    assert_same_books(leg, before, &SipMessage::Response(response.clone()));
    response
}

/// A message read back off the wire teaches a leg what composing it did, for
/// both sides of a call: opening, reliable ring, PRACK, answer, ACK, BYE.
#[test]
fn a_message_read_back_teaches_what_composing_it_taught() {
    let addresses = Addresses {
        ruri: "sip:callee@pivot.invalid",
        from: "<sip:caller@pivot.invalid>",
        to: "<sip:callee@pivot.invalid>",
    };
    let mut uac = stack("A", "r1a2b3");
    for (method, cseq) in [(Method::Options, None), (Method::Invite, Some(41))] {
        sends(&mut uac, |leg| {
            leg.out_of_dialog(method, &addresses, &[], Vec::new(), None, cseq).expect("sent")
        });
    }
    let mut uac = calling();
    let mut uas = ringing("B").0;
    let ring = answers(&mut uas, 183, &reliable("7"));
    uac.learn_response(&ring);
    let prack =
        sends(&mut uac, |leg| leg.prack(None, &[], Vec::new(), None, None).expect("a PRACK"));
    uas.learn_request(&prack);
    answers(&mut uas, 200, &[]);
    let answer = Answer { status: 200, reason: "OK", cseq_method: Some("INVITE"), early_tag: None };
    let before = uas.clone();
    let ok = uas.respond(&answer, &[], Vec::new(), None).expect("a 200");
    assert_same_books(&uas, before, &SipMessage::Response(ok.clone()));
    uac.learn_response(&ok);
    sends(&mut uac, |leg| leg.ack_for(&ok, &[], Vec::new(), None, None).expect("an ACK"));
    for leg in [&mut uac, &mut uas] {
        sends(leg, |leg| {
            leg.in_dialog(Method::Info, &[], Vec::new(), None, Some(90)).expect("one")
        });
        sends(leg, |leg| leg.in_dialog(Method::Bye, &[], Vec::new(), None, None).expect("a BYE"));
    }
}

/// A request naming a dialog that is not the leg's leaves the leg's own as it
/// was, and taking a composed message back frees none of its branches.
#[test]
fn a_request_on_another_dialog_moves_none_of_the_leg_s() {
    let mut uac = calling();
    let stray = b"BYE sip:callee@pivot.invalid SIP/2.0\r\n\
        Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-stray\r\nMax-Forwards: 70\r\n\
        From: <sip:caller@pivot.invalid>;tag=a\r\nTo: <sip:callee@pivot.invalid>;tag=b\r\n\
        Call-ID: other@pivot.invalid\r\nCSeq: 70 BYE\r\nContent-Length: 0\r\n\r\n";
    let stray = sip_message::CustomParser::new().parse(stray).expect("a BYE");
    let before = format!("{uac:#?}");
    uac.learn_sent(&stray);
    uac.strays.clear();
    assert_eq!(format!("{uac:#?}"), before);

    let books = uac.clone();
    let taken_back = uac.fresh_branch();
    uac.unlearn(books);
    assert_ne!(uac.fresh_branch(), taken_back);
}
