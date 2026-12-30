//! The CSeq a leg's next request takes, and what a response that is not the
//! leg's own teaches it.

use sip_message::SipMessage;

use super::super::tests::{calling, ringing};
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
