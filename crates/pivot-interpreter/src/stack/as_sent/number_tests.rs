//! The CSeq a leg's next request takes, and what a response that is not the
//! leg's own teaches it.

use sip_message::{SipMessage, SipRequest};

use super::super::tests::{calling, ringing, stack};
use super::super::*;
use super::stray_tests::{answer, foreign_invite, read};

fn info(leg: &mut LegStack) -> u32 {
    let sent = leg.in_dialog(Method::Info, &[], Vec::new(), None, None).expect("an INFO");
    sent.cseq().seq()
}

/// Whichever side of the call it is on, the number published is the number the
/// next composed request carries.
#[test]
fn the_next_cseq_is_the_one_the_next_request_carries() {
    let mut uac = calling();
    let invite = uac.sent_invite().expect("an INVITE").clone();
    uac.learn_response(&answer(&invite, 180, "t1", "callee"));
    let mut uas = ringing("B").0;
    let rings = Answer { status: 180, reason: "R", cseq_method: None, early_tag: None };
    uas.respond(&rings, &[], Vec::new(), None).expect("a 180");
    for mut leg in [uac, uas] {
        for _ in 0..2 {
            let next = leg.next_cseqs();
            assert_eq!(next, [info(&mut leg)]);
        }
    }
}

/// A refused call leaves its count: the PRACK of its early dialog, ended by
/// the refusal, is a number the next INVITE of the leg goes past.
#[test]
fn the_next_cseq_after_a_refusal_is_past_the_ended_dialog_s() {
    let mut uac = calling();
    let invite = uac.sent_invite().expect("an INVITE").clone();
    let reliable = String::from_utf8(answer(&invite, 183, "t1", "callee").image().to_vec());
    let reliable = reliable.expect("text").replace("CSeq:", "Require: 100rel\r\nRSeq: 1\r\nCSeq:");
    let SipMessage::Response(reliable) = read(&reliable) else { panic!("a response") };
    uac.learn_response(&reliable);
    let prack = uac.prack(None, &[], Vec::new(), None, None).expect("a PRACK");
    assert_eq!(prack.cseq().seq(), 2);
    let refusal = answer(&invite, 407, "t1", "callee");
    uac.learn_response(&refusal);
    uac.ack_for(&refusal, &[], Vec::new(), None, None).expect("an ACK");
    assert_eq!(uac.next_cseqs(), [3]);
}

/// A response to a request the leg never sent, under another Call-ID and on a
/// branch no request of the leg's used.
#[test]
fn a_response_under_another_call_id_teaches_the_leg_nothing() {
    let mut uac = calling();
    let own = uac.sent_invite().expect("an INVITE").clone();
    uac.learn_response(&answer(&own, 200, "t1", "callee"));
    let before = format!("{uac:#?}");
    let text = String::from_utf8(own.image().to_vec()).expect("text");
    let other = text
        .replace(own.call_id().as_str(), "third@pivot.invalid")
        .replace("branch=", "branch=z9hG4bK-third-");
    let SipMessage::Request(other) = read(&other) else { panic!("a request") };
    uac.learn_response(&answer(&other, 200, "t1", "elsewhere"));
    assert_eq!(format!("{uac:#?}"), before);
}

/// The dialog a 2xx to a stated INVITE opens is not the leg's, so its ACK is
/// the document's to state.
#[test]
fn the_ack_of_a_2xx_to_a_stated_invite_is_refused_by_name() {
    let mut uac = calling();
    let foreign = foreign_invite(&mut uac);
    let ok = answer(&foreign, 200, "t1", "elsewhere");
    let refused = uac.ack_for(&ok, &[], Vec::new(), None, None).expect_err("no ACK");
    assert!(matches!(refused, StackError::StrayDialog { status: 200, .. }), "{refused}");
}

/// On a leg that has no call, a request opening none states who its peer is,
/// under whatever Call-ID it came.
#[test]
fn a_request_to_a_leg_with_no_call_states_its_peer() {
    let mut uas = stack("B", "127.0.0.1:5060");
    let options = "OPTIONS sip:callee@127.0.0.1:5060 SIP/2.0\r\n\
         Via: SIP/2.0/UDP 127.0.0.1:5070;branch=z9hG4bK-ping\r\nMax-Forwards: 70\r\n\
         From: <sip:probe@pivot.invalid>;tag=p1\r\nTo: <sip:callee@pivot.invalid>\r\n\
         Call-ID: ping@pivot.invalid\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n";
    let SipMessage::Request(options) = read(options) else { panic!("a request") };
    uas.learn_request(&options);
    assert_eq!(uas.remote_tag(), Some("p1"));
}

/// A request inside a dialog under another Call-ID, the peer's own tag on it,
/// is held for its answer and moves nothing of the leg's dialog.
#[test]
fn a_request_of_another_call_s_dialog_moves_nothing_of_the_leg_s() {
    let mut uac = calling();
    let own = uac.sent_invite().expect("an INVITE").clone();
    uac.learn_response(&answer(&own, 200, "t1", "callee"));
    let other = "INVITE sip:caller@127.0.0.1:5060 SIP/2.0\r\n\
         Via: SIP/2.0/UDP 127.0.0.1:5070;branch=z9hG4bK-other\r\nMax-Forwards: 70\r\n\
         From: <sip:callee@pivot.invalid>;tag=t1\r\nTo: <sip:caller@pivot.invalid>;tag=other\r\n\
         Call-ID: third@pivot.invalid\r\nCSeq: 90 INVITE\r\nContact: <sip:elsewhere@127.0.0.1:5070>\r\nContent-Length: 0\r\n\r\n";
    let SipMessage::Request(other) = read(other) else { panic!("a request") };
    let before = format!("{uac:#?}");
    uac.learn_request(&other);
    assert_eq!(uac.received.pop().as_ref().map(SipRequest::image), Some(other.image()));
    assert_eq!(format!("{uac:#?}"), before);
}
