//! A callee's 481 to a request relayed on his early dialog, by who dialled
//! him: on the process that did, it is the callee's own and the sender reads
//! it; on another, his refusal may have died with that process, and the sender
//! reads the 487 of a relay toward an ended leg, which ends her request alone
//! (RFC 5057 §5.1).

use b2bua_core::turn_driver::{Driver, Session, Step};
use call::features::{Relay18xMessages, RelayFirst18xStrategy, RelayFirst18xTo180Feature};
use call::{Call, CallModelState, DialogState, RelayOwner};
use sip_message::Method;

use crate::calls::{bridged, ringing};

/// A node that did not dial the callee.
fn another() -> RelayOwner {
    RelayOwner::new("w1", "boot-2")
}

/// The rule that takes bob's `status` to alice's request of `asked`, relayed to
/// him by `call`'s node, and what alice draws. The call is left as it was.
fn draws(call: &mut Session<'_>, asked: Step, status: u16) -> (Option<&'static str>, Vec<u16>) {
    let before = call.call().state;
    let (Step::Sends(_, method) | Step::SendsBare(_, method)) = asked.clone() else {
        panic!("{asked:?} sends no request")
    };
    call.run([asked]);
    let turn = call.turned(Step::AnswersLast("b-1", method, status));
    let drawn = (turn.rule, turn.statuses_to("a"));
    assert_eq!(call.call().state, before, "the 481 ends nothing");
    drawn
}

#[test]
fn a_481_on_an_early_dialog_another_node_dialled_ends_the_request_alone() {
    for asked in [Step::SendsBare("a", Method::Update), Step::Sends("a", Method::Info)] {
        let driver = Driver::new();
        let mut call = ringing(&driver);
        call.served_by(another());
        ends_alone(&mut call, asked);
    }
}

/// A description in an INFO offers nothing (RFC 3264 §4).
#[test]
fn a_481_to_an_info_with_a_description_is_no_denied_offer() {
    let driver = Driver::new();
    let mut call = ringing(&driver);
    call.served_by(another());
    let body = "v=0\r\no=a 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n";
    let described =
        format!("Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{body}", body.len());
    call.step_edited(Step::SendsBare("a", Method::Info), &|text| {
        let text = String::from_utf8_lossy(text);
        text.replace("Content-Length: 0\r\n\r\n", &described).into_bytes()
    });
    let asked = call.peer("b-1").and_then(|bob| bob.last_of(&Method::Info)).expect("his INFO");
    assert_eq!(asked.body(), body.as_bytes(), "the description reached him");
    assert_eq!(call.turned(Step::AnswersLast("b-1", Method::Info, 481)).statuses_to("a"), [487]);
}

#[test]
fn a_481_on_an_early_dialog_dialled_before_the_process_restarted_ends_the_request_alone() {
    let driver = Driver::new();
    let mut call = ringing(&driver);
    call.restarted();
    ends_alone(&mut call, Step::SendsBare("a", Method::Update));
}

/// bob's 481 to alice's request of `asked` draws her a 487 and leaves his leg
/// as it was, the relay closed.
fn ends_alone(call: &mut Session<'_>, asked: Step) {
    let drawn = draws(call, asked.clone(), 481);
    assert_eq!(drawn, (Some("early-481-of-a-lost-refusal"), vec![487]), "{asked:?}");
    let bob = call::helpers::find_leg(call.call(), "b-1").expect("bob's leg");
    assert!(bob.dialogs.iter().any(|d| d.state == DialogState::Early), "his leg stands");
    assert!(bob.dialogs.iter().all(|d| d.requests.is_empty()), "the relay is closed");
}

#[test]
fn a_481_on_an_early_dialog_this_node_dialled_is_relayed() {
    let driver = Driver::new();
    let drawn = draws(&mut ringing(&driver), Step::SendsBare("a", Method::Update), 481);
    assert_eq!(drawn, (Some("relay-non-invite-failure"), vec![481]));
}

/// The rule that takes bob's 481 to alice's UPDATE, relayed to him by another
/// process than the one that dialled him, on the record `standing` leaves.
fn taken_on(standing: impl FnOnce(&mut Call)) -> Option<&'static str> {
    let driver = Driver::new();
    let mut call = ringing(&driver);
    call.served_by(another()).run([Step::SendsBare("a", Method::Update)]);
    let mut record = call.call().clone();
    standing(&mut record);
    call.revert_to(record);
    call.turned(Step::AnswersLast("b-1", Method::Update, 481)).rule
}

#[test]
fn a_481_on_a_confirmed_dialog_is_relayed_though_she_is_unanswered() {
    let rule = taken_on(|record| {
        for dialog in record.b_legs[0].dialogs.iter_mut() {
            dialog.state = DialogState::Confirmed;
        }
        assert_eq!(record.a_leg.invite_final_sent(), None, "she is unanswered");
    });
    assert_eq!(rule, Some("relay-non-invite-failure"));
}

#[test]
fn a_481_on_a_call_going_away_is_no_lost_refusals() {
    let rule = taken_on(|record| record.state = CallModelState::Terminating);
    assert_ne!(rule, Some("early-481-of-a-lost-refusal"));
}

/// bob's early media is played to her behind this stack's own 200, so his
/// dialog is early on an answered call.
#[test]
fn a_481_on_an_early_dialog_of_an_answered_call_is_relayed() {
    let driver = Driver::new().with_route(|route| {
        route.features.relay_first_18x_to_180 = Some(RelayFirst18xTo180Feature {
            strategy: RelayFirst18xStrategy::PromotePemTo200,
            messages: Relay18xMessages::All,
        });
    });
    let mut call = driver.dial();
    call.run([Step::AnswersWith("b-1", 183, vec![("P-Early-Media", "sendrecv")]), Step::AliceAcks]);
    call.served_by(another());
    let bob = call::helpers::find_leg(call.call(), "b-1").expect("bob's leg");
    assert!(bob.dialogs.iter().all(|d| d.state == DialogState::Early), "he has not answered");
    assert_eq!(call.call().a_leg.invite_final_sent(), Some(200));
    let drawn = draws(&mut call, Step::SendsBare("a", Method::Options), 481);
    assert_eq!(drawn, (Some("relay-non-invite-failure"), vec![481]));
}

#[test]
fn another_final_and_a_481_past_the_answer_are_relayed_wherever_the_call_is_served() {
    let driver = Driver::new();
    for (mut call, status) in [(ringing(&driver), 488), (bridged(&driver), 481)] {
        call.served_by(another());
        assert_eq!(call.call().state, CallModelState::Active);
        let drawn = draws(&mut call, Step::SendsBare("a", Method::Update), status);
        assert_eq!(drawn, (Some("relay-non-invite-failure"), vec![status]));
    }
}
