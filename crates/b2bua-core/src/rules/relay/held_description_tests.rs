//! The session a dialog's peer holds, as the exchanges crossing the dialog
//! leave it, and what a later response then carries.

use call::{Call, Ladder, LegState, ResponderAck};
use sip_message::parser::custom::CustomParser;
use sip_message::{DescriptionAt, SipMessage, SipParser, SipRequest};

use super::{later_response, note_offer_settled, LaterResponse};
use crate::config::{AsWritten, B2buaConfig};
use crate::initial_invite::build_initial_call;
use crate::rules::relay::sdp_dialogs::dialog_session;
use crate::rules::relay::sdp_role::{Answers, Carried, Rides};
use crate::rules::relay::sdp_session::{continue_crossing, continue_on_leg, Crossing, Leaving};
use crate::rules::relay::Author;
use crate::test_call::{invite, src};

/// A confirmed caller leg `a` and confirmed legs `b-1`, `b-2`.
fn call() -> Call {
    let config = B2buaConfig { self_ordinal: "w0".into(), ..Default::default() };
    let mut call =
        build_initial_call(&invite("sdp"), src(), &config, &mut sip_ids::TurnIds::fixed(1), 0);
    call::testkit::stage_leg(&mut call.a_leg, LegState::Confirmed);
    for id in ["b-1", "b-2"] {
        let mut leg = call.a_leg.clone();
        leg.leg_id = id.into();
        call.b_legs.push(leg);
    }
    call
}

fn sdp(origin: &str, port: u16) -> String {
    format!(
        "v=0\r\no={origin}\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio {port} RTP/AVP 0\r\n"
    )
}

/// `b-1`'s offer, opening the session, as it reaches `a`, whose answer is
/// still owed.
fn offered_to_a(c: &mut Call) -> Vec<u8> {
    let body = sdp("bob 202 1 IN IP4 192.0.2.2", 20000).into_bytes();
    let at = Some(DescriptionAt::whole(body.len()));
    let crossing = Crossing {
        dialog: None,
        author: Author::Leg("b-1"),
        authored_on: None,
        wrote: None,
        carried: Carried::Opening,
        answers: Answers::Nothing,
    };
    continue_crossing(c, "a", crossing, body, at, &AsWritten)
}

fn held_by_a(c: &Call) -> Option<Vec<u8>> {
    let state = dialog_session(c, "a", None).expect("a's session state");
    state.held_description.as_ref().map(|held| held.bytes.clone())
}

/// `a`'s ACK describing her answer to the offer of the 2xx it acknowledges
/// completes that exchange: she holds the offer as it reached her (RFC 3264
/// §4). An ACK describing nothing leaves her holding no session.
#[test]
fn an_ack_answering_a_2xx_offer_leaves_its_sender_holding_that_offer() {
    for described in [true, false] {
        let mut c = call();
        let offer = offered_to_a(&mut c);
        assert_eq!(held_by_a(&c), None, "an open offer moves nothing");
        let leaving = if described {
            Leaving::description(sdp("alice 1 1 IN IP4 192.0.2.10", 10000).into_bytes())
        } else {
            Leaving { body: Vec::new(), content_type: None, headers: Vec::new() }
        };
        let rides = Rides::Ack { owed: Some(&offer) };
        continue_on_leg(&mut c, "b-1", None, Author::Leg("a"), rides, leaving, &AsWritten);
        let expected = described.then_some(offer);
        assert_eq!(held_by_a(&c), expected, "described: {described}");
    }
}

/// While `a` holds no session, the final to her offerless INVITE by the
/// author of the offer she was shown is no later description; by another
/// author it carries none (RFC 3261 §13.2.1). The final to an INVITE that
/// carried the offer is no later description either way.
#[test]
fn before_the_answer_only_another_authors_final_to_an_offerless_invite_withholds() {
    let mut c = call();
    offered_to_a(&mut c);
    let later =
        |by: &str, offerless: bool| later_response(&c, "a", None, Author::Leg(by), offerless);
    assert_eq!(later("b-1", true), None, "the offer's author");
    assert_eq!(later("b-2", true), Some(LaterResponse::Withholds), "another author");
    assert_eq!(later("b-2", false), None, "an INVITE that carried the offer");
}

/// `a`'s PRACK naming the reliable provisional of RSeq 1 shown to her
/// offerless INVITE, describing `body`.
fn prack(body: &str) -> SipRequest {
    let raw = format!(
        "PRACK sip:b2bua@192.0.2.100 SIP/2.0\r\nContact: <sip:fixture@192.0.2.99>\r\n\
         Via: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-prack\r\n\
         From: <sip:a@192.0.2.1>;tag=a\r\nTo: <sip:b@192.0.2.100>;tag=b\r\n\
         Call-ID: c\r\nCSeq: 2 PRACK\r\nRAck: 1 1 INVITE\r\nMax-Forwards: 70\r\n\
         Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let SipMessage::Request(req) = CustomParser::new().parse(raw.as_bytes()).unwrap() else {
        panic!("a request")
    };
    req
}

/// This stack's bare 200 to `a`'s PRACK naming the reliable provisional that
/// carried its offer to her offerless INVITE takes her answer: she holds that
/// offer (RFC 3262 §5). Naming one that carried no description, the PRACK
/// carries an offer of hers, which completes no exchange.
#[test]
fn a_prack_answers_the_offer_its_provisional_carried_and_offers_otherwise() {
    for carried_offer in [true, false] {
        let mut c = call();
        let offer = offered_to_a(&mut c);
        let (ladder, responder) = (Ladder::Acknowledged, ResponderAck::RelayedPrack);
        let mut shown =
            call::testkit::shown_provisional("b-1", "bob", 1, 1, "", 1, ladder, responder);
        shown.shown.as_mut().expect("shown").carried_sdp = carried_offer;
        c.provisionals.push(shown);
        let request = prack(&sdp("alice 1 1 IN IP4 192.0.2.10", 10000));
        let rides = Rides::OwnResponse { request: &request, status: 200 };
        let bare = Leaving { body: Vec::new(), content_type: None, headers: Vec::new() };
        continue_on_leg(&mut c, "a", None, Author::Stack, rides, bare, &AsWritten);
        let expected = carried_offer.then_some(offer);
        assert_eq!(held_by_a(&c), expected, "the provisional carried an offer: {carried_offer}");
    }
}

/// `a` takes an offer of this stack's own: she holds it where this stack runs a
/// session timer with her, whose refresh offers it again. A refusal moves
/// nothing, and neither does a 2xx on a leg that runs none.
#[test]
fn an_own_offer_taken_is_held_where_a_session_timer_runs() {
    let every = call::features::SessionTimer { interval_sec: 600, min_se_sec: 90 };
    let own = call::RequestRecord {
        origin: call::RequestOrigin::Own,
        offered: true,
        ..call::RequestRecord::relayed("UPDATE", 2, 0)
    };
    for (timed, status, held) in [(true, 200, true), (true, 488, false), (false, 200, false)] {
        let mut c = call();
        c.a_leg.session_timer = timed.then(|| Box::new(call::LegSessionTimer::new(every)));
        let offer = offered_to_a(&mut c);
        let id = c.a_leg.dialogs.iter().next().expect("a's dialog").id();
        let holder = call::helpers::RecordHolder::Dialog(id);
        note_offer_settled(&mut c, "a", (&holder, &own), Some(status));
        assert_eq!(held_by_a(&c), held.then_some(offer), "timed: {timed}, answered {status}");
    }
}
