//! A message stated as it is sent moves nothing of a dialog or of an INVITE
//! transaction its leg already has.

use sip_message::{SipMessage, SipParser, SipRequest, SipResponse};

use super::super::tests::{calling, ringing, stack};
use super::super::*;

const FOREIGN: &str = "other@pivot.invalid";

pub fn read(text: &str) -> SipMessage {
    sip_message::CustomParser::new().parse(text.as_bytes()).expect("a SIP message")
}

/// An INVITE under a Call-ID, a tag and a CSeq that are not the leg's.
pub fn foreign_invite(leg: &mut LegStack) -> SipRequest {
    let invite = format!(
        "INVITE sip:callee@pivot.invalid SIP/2.0\r\n\
         Via: SIP/2.0/UDP 127.0.0.1:5060;branch={}\r\nMax-Forwards: 70\r\n\
         From: <sip:other@pivot.invalid>;tag=other\r\nTo: <sip:elsewhere@pivot.invalid>\r\n\
         Call-ID: {FOREIGN}\r\nCSeq: 70 INVITE\r\nContact: <sip:other@127.0.0.1:5060>\r\n\
         Content-Length: 0\r\n\r\n",
        leg.fresh_branch()
    );
    let message = read(&invite);
    leg.learn_sent(&message);
    let SipMessage::Request(request) = message else { panic!("a request") };
    request
}

/// The response `status` to `request`, its UAS answering as `user` under `tag`.
pub fn answer(request: &SipRequest, status: u16, tag: &str, user: &str) -> SipResponse {
    let row = |name: &str| sip_message::sniff::header_value(request.image(), name).unwrap();
    let response = format!(
        "SIP/2.0 {status} R\r\nVia: {}\r\nFrom: {}\r\nTo: {};tag={tag}\r\nCall-ID: {}\r\n\
         CSeq: {}\r\nContact: <sip:{user}@127.0.0.1:5070>\r\nContent-Length: 0\r\n\r\n",
        row("Via"),
        row("From"),
        row("To"),
        row("Call-ID"),
        row("CSeq")
    );
    let SipMessage::Response(response) = read(&response) else { panic!("a response") };
    response
}

fn own_invite(leg: &LegStack) -> SipRequest {
    leg.sent_invites.first().expect("the leg called").clone()
}

fn bye(leg: &mut LegStack) -> SipRequest {
    leg.in_dialog(Method::Bye, &[], Vec::new(), None, None).expect("a BYE")
}

#[test]
fn a_foreign_invite_takes_no_call_still_unanswered() {
    let mut uac = calling();
    let own = own_invite(&uac);
    foreign_invite(&mut uac);
    assert_eq!(uac.call_id(), own.call_id().as_str());

    let ok = answer(&own, 200, "t1", "callee");
    uac.learn_response(&ok);
    let ack = uac.ack_for(&ok, &[], Vec::new(), None, None).expect("an ACK");
    assert_eq!((ack.call_id(), ack.cseq().seq()), (own.call_id(), 1));
    assert_eq!(ack.from().tag(), own.from().tag());
    assert_eq!(bye(&mut uac).cseq().seq(), 2);
}

#[test]
fn a_foreign_invite_takes_no_call_the_leg_is_being_offered() {
    let (mut uas, invite) = ringing("B");
    foreign_invite(&mut uas);
    assert_eq!(uas.call_id(), invite.call_id().as_str());

    let ok = Answer { status: 200, reason: "OK", cseq_method: Some("INVITE"), early_tag: None };
    let ok = uas.respond(&ok, &[], Vec::new(), None).expect("a 200");
    let bye = bye(&mut uas);
    assert_eq!((bye.call_id(), bye.from().tag()), (invite.call_id(), ok.to().tag()));
    assert_eq!(bye.cseq().seq(), 1);
}

#[test]
fn a_foreign_invite_is_neither_cancelled_nor_counted_for_a_ringing_one() {
    let mut uac = calling();
    let own = own_invite(&uac);
    uac.learn_response(&answer(&own, 180, "t1", "callee"));
    foreign_invite(&mut uac);

    let cancel = uac.cancel(&[]).expect("a CANCEL");
    assert_eq!((cancel.call_id(), cancel.cseq().seq()), (own.call_id(), 1));
    uac.learn_response(&answer(&own, 200, "t2", "callee"));
    assert_eq!(bye(&mut uac).cseq().seq(), 2);
}

/// Everything of an answered call but its confirmation: the 2xx to a foreign
/// INVITE, under the very tag the leg's dialog has, moves none of it.
#[test]
fn the_answer_to_a_foreign_invite_teaches_the_leg_nothing() {
    let mut uac = calling();
    let own = own_invite(&uac);
    uac.learn_response(&answer(&own, 200, "t1", "callee"));
    let foreign = foreign_invite(&mut uac);
    let before = format!("{uac:#?}");
    uac.learn_response(&answer(&foreign, 200, "t1", "elsewhere"));
    assert_eq!(format!("{uac:#?}"), before);

    let bye = bye(&mut uac);
    assert_eq!(bye.request_uri().to_string(), "sip:callee@127.0.0.1:5070");
    assert_eq!(bye.to().tag(), Some("t1"));
}

/// `request` as the wire holds it, `from` replaced by `to` in it.
fn altered(request: &SipRequest, from: &str, to: &str) -> SipMessage {
    let text = String::from_utf8(request.image().to_vec()).expect("text");
    assert!(text.contains(from), "{text}");
    read(&text.replace(from, to))
}

/// The leg's own INVITE stated again on another branch: its refusal ends that
/// one alone, and is acknowledged on its branch.
#[test]
fn the_refusal_of_a_second_copy_ends_no_ringing_call() {
    let mut uac = calling();
    let own = own_invite(&uac);
    uac.learn_response(&answer(&own, 180, "t1", "callee"));
    let second = altered(&own, "branch=", "branch=z9hG4bK-second-");
    uac.learn_sent(&second);
    let SipMessage::Request(second) = second else { panic!("a request") };
    let merged = answer(&second, 482, "t2", "callee");
    uac.learn_response(&merged);
    assert!(!uac.owes_ack(&merged), "the 482 answers no INVITE of the leg's own");
    let ack = uac.ack_for(&merged, &[], Vec::new(), None, None).expect("an ACK");
    assert_eq!(ack.top_via().branch(), second.top_via().branch());

    assert!(uac.rings_early());
    let ok = answer(&own, 200, "t1", "callee");
    assert!(uac.owes_ack(&ok), "the leg's own INVITE still owes its ACK");
    uac.in_dialog(Method::Info, &[], Vec::new(), None, None).expect("the early dialog rings");
    uac.learn_response(&ok);
    assert_eq!(bye(&mut uac).cseq().seq(), 3);
}

/// The leg's own INVITE sent again byte for byte is that INVITE.
#[test]
fn a_retransmission_stated_by_hand_is_the_leg_s_own_invite() {
    let mut uac = calling();
    let own = own_invite(&uac);
    uac.learn_sent(&SipMessage::Request(own.clone()));
    uac.learn_response(&answer(&own, 200, "t1", "callee"));
    let bye = bye(&mut uac);
    assert_eq!((bye.cseq().seq(), bye.to().tag()), (2, Some("t1")));
}

#[test]
fn an_ack_of_another_call_acknowledges_nothing_of_the_leg_s() {
    let mut uac = calling();
    let own = own_invite(&uac);
    let ok = answer(&own, 200, "t1", "callee");
    uac.learn_response(&ok);
    let ack = uac.clone().ack_for(&ok, &[], Vec::new(), None, None).expect("an ACK");
    uac.learn_sent(&altered(&ack, own.call_id().as_str(), FOREIGN));
    assert!(uac.owes_ack(&ok));
}

/// A number behind the dialog's, stated on purpose, takes the leg's own back
/// to none it already sent.
#[test]
fn a_stated_cseq_behind_the_dialog_s_leaves_its_count() {
    let mut uac = calling();
    uac.learn_response(&answer(&own_invite(&uac), 200, "t1", "callee"));
    let info = uac.in_dialog(Method::Info, &[], Vec::new(), None, None).expect("an INFO");
    uac.learn_sent(&altered(&info, "CSeq: 2 INFO", "CSeq: 1 INFO"));
    assert_eq!(bye(&mut uac).cseq().seq(), 3);
}

/// A re-INVITE of a dialog nobody holds is no call of the leg's: its first
/// ordinary request still opens one.
#[test]
fn a_foreign_reinvite_leaves_a_leg_outside_any_dialog() {
    let mut uac = stack("A", "r1a2b3");
    let tagged = "To: <sip:elsewhere@pivot.invalid>;tag=nobody";
    let invite = foreign_invite(&mut uac.clone());
    uac.learn_sent(&altered(&invite, "To: <sip:elsewhere@pivot.invalid>", tagged));
    assert!(uac.outside_any_dialog());
}

/// A final to an INVITE that has one is no message of its transaction (RFC
/// 3261 §17.2.1): the dialog the first opened stays, and none opens after a
/// refusal.
#[test]
fn a_second_final_moves_nothing() {
    for (first, holds) in [(200, true), (486, false)] {
        let mut uas = ringing("B").0;
        let status = Answer { status: first, reason: "R", cseq_method: None, early_tag: None };
        let sent = uas.respond(&status, &[], Vec::new(), None).expect("a final");
        let tag = sent.to().tag().expect("a tag").to_string();
        let text = String::from_utf8(sent.image().to_vec()).expect("text");
        let contact = "Contact: <sip:elsewhere@127.0.0.1:5060>\r\nContent-Length: 0";
        let second = text
            .replace(&tag, "elsewhere")
            .replace(&format!("SIP/2.0 {first}"), "SIP/2.0 200")
            .replace("Content-Length: 0", if holds { "Content-Length: 0" } else { contact });
        uas.learn_sent(&read(&second));
        assert_eq!((uas.has_dialog(), uas.local_tag()), (holds, tag.as_str()), "after a {first}");
    }
}
