//! The landing pass leaves the ACK of a non-2xx final as its builder made it
//! (RFC 3261 §17.1.1.3): the transaction layer sends the one a copy repeats
//! and states no header on it. The ACK of a 2xx takes the call's stated
//! headers and the rewrite point's edits (§13.2.2.4).

use std::time::Duration;

use b2bua_sdk::rewrite::{Edit, Outbound, Rewrite};
use call::features::StatedHeaders;
use call::header_update::HeaderUpdate;
use sip_message::{SipMessage, SipRequest, SipResponse};

use super::*;
use crate::answer_deadline::AnswerBudgets;
use crate::effects::{HandlerEffects, OutboundSipEffect};
use crate::landing::{land, Landing};
use crate::rules::relay;
use crate::unheld_response::{ack_on_dialog, answer_unheld_response};

/// The header the call states on every message, and the one the point sets.
const STATED: &str = "X-Stated";
const POINT: &str = "X-Point";

fn marking(_: &Outbound<'_>) -> Rewrite {
    Rewrite { edits: vec![Edit::set(POINT, vec!["p".into()])], notes: vec![] }
}

fn marked_config() -> B2buaConfig {
    B2buaConfig { outbound_rewrite: Some(marking), ..config() }
}

/// A call with a confirmed dialog on `c-1` that states [`STATED`] on every
/// message.
fn stating_call() -> Call {
    let mut call = call_with_a_dialog("c-1", DialogState::Confirmed, &LOOSE);
    let mut stated = StatedHeaders::default();
    stated.every_message.insert(STATED.into(), HeaderUpdate::line("s"));
    let mut features = crate::decision::default_platform_features();
    features.stated_headers = Some(stated);
    call.features = Some(Box::new(features));
    call
}

/// The callee's 487 to a re-INVITE on `c-1` of `call`.
fn the_487(call: &Call) -> SipResponse {
    let CallEvent::Sip { message, .. } = refused(call, THIS, REINVITE, &key()) else {
        panic!("a SIP event")
    };
    let SipMessage::Response(resp) = *message else { panic!("a response") };
    resp
}

/// The callee's 200 to the same re-INVITE.
fn the_200(call: &Call) -> SipResponse {
    let refusal = String::from_utf8(the_487(call).image().to_vec()).expect("text");
    let taken = refusal.replacen("487 Request Terminated", "200 OK", 1).replacen(
        "CSeq:",
        "Contact: <sip:carol@192.0.2.3:5070>\r\nCSeq:",
        1,
    );
    match CustomParser::new().parse(taken.as_bytes()).expect("a response") {
        SipMessage::Response(resp) => resp,
        SipMessage::Request(_) => panic!("a response"),
    }
}

fn text(req: &SipRequest) -> String {
    String::from_utf8_lossy(req.image()).into_owned()
}

/// The text `sent` leaves `call` as once landed, and which of the two headers
/// it carries.
fn landed(call: Call, sent: OutboundSipEffect) -> (String, [bool; 2]) {
    let config = marked_config();
    let budget = Duration::from_secs(5);
    let landing = Landing {
        config: &config,
        budgets: AnswerBudgets { http: budget, admit: budget, decision: budget, release: budget },
        refresh_period: Duration::from_secs(60),
    };
    let mut effects = HandlerEffects::new();
    effects.outbound.push(sent);
    let result = land(HandlerResult { call, effects }, &landing, 1_000);
    let OutboundBody::Request(req) = &result.effects.outbound[0].body else { panic!("a request") };
    let carries = |name: &str| req.raw(HeaderName::from(name)).next().is_some();
    (text(req), [carries(STATED), carries(POINT)])
}

fn leaves_as_built(call: Call, ack: OutboundSipEffect) {
    let OutboundBody::Request(built) = &ack.body else { panic!("a request") };
    let built = text(built);
    assert_eq!(landed(call, ack), (built, [false, false]));
}

#[test]
fn the_ack_of_a_refused_reinvite_on_a_held_dialog_leaves_as_built() {
    let call = stating_call();
    let leg = call::helpers::find_leg(&call, "c-1").expect("the leg");
    let dialog = leg.dialogs.confirmed().expect("the dialog");
    let answer = ack_on_dialog(&config(), (leg, dialog), &the_487(&call)).expect("the ACK");
    leaves_as_built(call, answer.ack);
}

#[test]
fn the_ack_of_a_non_2xx_built_from_its_extension_leaves_as_built() {
    let call = stating_call();
    let from = ("192.0.2.3".into(), 5070);
    let mut ids = sip_ids::TurnIds::fixed(1);
    let answer = answer_unheld_response(&config(), &the_487(&call), from, &mut ids, 1_000);
    leaves_as_built(call, answer.expect("the ACK").ack);
}

#[test]
fn the_ack_of_a_non_2xx_to_a_round_the_record_lost_leaves_as_built() {
    let call = stating_call();
    let leg = call::helpers::find_leg(&call, "c-1").expect("the leg");
    let ack = relay::ack_lost_non_2xx(&call.call_ref, leg, &config(), &the_487(&call));
    leaves_as_built(call, ack.expect("the ACK"));
}

#[test]
fn the_ack_and_the_bye_of_an_unheld_2xx_take_what_the_call_states() {
    let call = stating_call();
    let from = ("192.0.2.3".into(), 5070);
    let mut ids = sip_ids::TurnIds::fixed(1);
    let answer = answer_unheld_response(&config(), &the_200(&call), from, &mut ids, 1_000);
    let sent = answer.expect("the ACK and the BYE").into_effects();
    assert_eq!(sent.len(), 2, "the ACK and the BYE");
    for effect in sent {
        assert_eq!(landed(call.clone(), effect).1, [true, true]);
    }
}
