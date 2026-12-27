//! The seam's decisions on sequences of descriptions crossing one dialog,
//! each named by the leg its author spoke on.

use call::{Call, LegState};
use sip_message::header::{HeaderValue, MediaType};
use sip_message::parser::custom::CustomParser;
use sip_message::{
    description_at, DescriptionAt, Method, SipMessage, SipParser, SipRequest, SipStr,
};

use super::{continue_crossing, continue_on_leg, Answers, Author, Carried, Crossing, Leaving};
use crate::config::{AsWritten, B2buaConfig, SdpCrossing, SdpForm, SdpFormPolicy};
use crate::initial_invite::build_initial_call;
use crate::rules::relay::{
    adopt_confirmed_dialog, continue_from_retired, next_origin_in_dialog, next_origin_on,
    next_owned_origin_on, Rides,
};
use crate::test_call::{invite, src};

/// A service policy that re-serializes a peer's description once the call has
/// a restatement: the test stand-in for a deployment's rule.
#[derive(Debug)]
struct CanonicalOnceRestated;

impl SdpFormPolicy for CanonicalOnceRestated {
    fn form(&self, crossing: &SdpCrossing) -> SdpForm {
        if crossing.by_peer && crossing.call_restated {
            SdpForm::Canonical
        } else {
            SdpForm::AsWritten
        }
    }
}

/// `AsWritten` is the stack's default; `Canonical` names [`CanonicalOnceRestated`].
fn policy(form: SdpForm) -> &'static dyn SdpFormPolicy {
    match form {
        SdpForm::AsWritten => &AsWritten,
        SdpForm::Canonical => &CanonicalOnceRestated,
    }
}

/// A confirmed caller leg `a` and confirmed legs `b-1`, `b-2`, `b-3`, each on
/// a dialog of the tags [`peer_request`] names.
fn call() -> Call {
    let config = B2buaConfig { self_ordinal: "w0".into(), ..Default::default() };
    let mut call =
        build_initial_call(&invite("sdp"), src(), &config, &mut sip_ids::TurnIds::fixed(1), 0);
    call::testkit::stage_leg(&mut call.a_leg, LegState::Confirmed);
    *call.a_leg.invite_final_sent_mut() = Some(200);
    call.a_leg.dialogs = Default::default();
    call.a_leg.dialogs.insert(call::Dialog::new("b", "a", call::DialogState::Confirmed, 1));
    for id in ["b-1", "b-2", "b-3"] {
        let mut leg = call.a_leg.clone();
        leg.leg_id = id.into();
        leg.call_id = format!("c-{id}");
        call.b_legs.push(leg);
    }
    call
}

fn sdp(origin: &str, port: u16) -> String {
    format!(
        "v=0\r\no={origin}\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio {port} RTP/AVP 0\r\n"
    )
}

/// What reaches leg `to` of `body` written by `author`, `carried` as stated.
fn send(call: &mut Call, to: &str, author: Author<'_>, carried: Carried, body: &str) -> String {
    send_in(call, to, author, carried, body, SdpForm::AsWritten)
}

/// [`send`] with the stack's form after a restatement stated.
fn send_in(
    call: &mut Call,
    to: &str,
    author: Author<'_>,
    carried: Carried,
    body: &str,
    form: SdpForm,
) -> String {
    let crossing = Crossing {
        dialog: None,
        author,
        authored_on: None,
        wrote: None,
        carried,
        answers: Answers::Nothing,
    };
    let at = Some(DescriptionAt::whole(body.len()));
    let out = continue_crossing(call, to, crossing, body.as_bytes().to_vec(), at, policy(form));
    String::from_utf8(out).unwrap()
}

/// What reaches `b-1` of `body`, written by `author`, inside its early dialog
/// `f1`.
fn in_f1(c: &mut Call, author: Author<'_>, carried: Carried, body: &str) -> String {
    let f1 = call::DialogId { our_tag: String::new(), peer_tag: "f1".into() };
    let body = body.as_bytes().to_vec();
    let whole = Some(DescriptionAt::whole(body.len()));
    let crossing = Crossing {
        dialog: Some(&f1),
        author,
        authored_on: None,
        wrote: None,
        carried,
        answers: Answers::Nothing,
    };
    let out = continue_crossing(c, "b-1", crossing, body, whole, &AsWritten);
    String::from_utf8(out).unwrap()
}

fn o_line(body: &str) -> &str {
    body.split("\r\n").find(|l| l.starts_with("o=")).unwrap()
}

/// The dialog's own author, once the stack has restated a version of its
/// session, no longer continues the versions the far party holds: its next
/// description, same sess-id, is restated above the stack's.
#[test]
fn the_authors_return_after_a_restatement_is_restated_above_it() {
    let mut c = call();
    send(
        &mut c,
        "a",
        Author::Leg("b-1"),
        Carried::Opening,
        &sdp("bob 202 1 IN IP4 192.0.2.2", 20000),
    );
    let spliced = send(
        &mut c,
        "a",
        Author::Leg("b-2"),
        Carried::InDialog,
        &sdp("carol 303 1 IN IP4 192.0.2.3", 30000),
    );
    assert_eq!(o_line(&spliced), "o=bob 202 2 IN IP4 192.0.2.2");
    let back = send(
        &mut c,
        "a",
        Author::Leg("b-1"),
        Carried::InDialog,
        &sdp("bob 202 2 IN IP4 192.0.2.2", 20002),
    );
    assert_eq!(o_line(&back), "o=bob 202 3 IN IP4 192.0.2.2", "never version 2 twice");
}

/// Authors sharing a sess-id (`o=- 0 0`) are told apart by the leg they speak
/// on: another leg's description is restated whatever its sess-id.
#[test]
fn another_leg_is_restated_whatever_its_session_id() {
    let mut c = call();
    send(&mut c, "a", Author::Leg("b-1"), Carried::Opening, &sdp("- 0 0 IN IP4 192.0.2.2", 20000));
    let spliced = send(
        &mut c,
        "a",
        Author::Leg("b-2"),
        Carried::InDialog,
        &sdp("- 0 0 IN IP4 192.0.2.3", 30000),
    );
    assert_eq!(o_line(&spliced), "o=- 0 1 IN IP4 192.0.2.2");
}

/// A plain relay stays byte-transparent: the dialog's author continuing its
/// own origin leaves as written, an unchanged description under the version
/// it already stated included (RFC 3264 §8).
#[test]
fn the_dialogs_own_author_leaves_as_written() {
    let mut c = call();
    send(
        &mut c,
        "a",
        Author::Leg("b-1"),
        Carried::Opening,
        &sdp("bob 202 1 IN IP4 192.0.2.2", 20000),
    );
    for body in [
        sdp("bob 202 2 IN IP4 192.0.2.2", 20002),
        sdp("bob 202 2 IN IP4 192.0.2.2", 20002),
        sdp("bob 202 3 IN IP4 192.0.2.2", 20004),
    ] {
        assert_eq!(send(&mut c, "a", Author::Leg("b-1"), Carried::InDialog, &body), body);
    }
    assert!(!c.a_leg.sdp_session.restated);
}

/// The dialog's author under another identity (RFC 4566 §5.2: its username
/// and address changed, its sess-id kept) states another session: restated
/// as the next version of the session the dialog carries, and so is every
/// later description of its own.
#[test]
fn the_authors_changed_identity_is_restated() {
    let mut c = call();
    send(
        &mut c,
        "a",
        Author::Leg("b-1"),
        Carried::Opening,
        &sdp("bob 202 1 IN IP4 192.0.2.2", 20000),
    );
    for (version, (origin, port)) in
        [("sbc 202 2 IN IP4 198.51.100.9", 20002), ("sbc 202 3 IN IP4 198.51.100.9", 20004)]
            .into_iter()
            .enumerate()
    {
        let out = send(&mut c, "a", Author::Leg("b-1"), Carried::InDialog, &sdp(origin, port));
        assert_eq!(o_line(&out), format!("o=bob 202 {} IN IP4 192.0.2.2", version + 2));
    }
}

/// The dialog's author under a new sess-id states another session: restated.
#[test]
fn the_authors_new_session_id_is_restated() {
    let mut c = call();
    send(
        &mut c,
        "a",
        Author::Leg("b-1"),
        Carried::Opening,
        &sdp("bob 202 1 IN IP4 192.0.2.2", 20000),
    );
    let out = send(
        &mut c,
        "a",
        Author::Leg("b-1"),
        Carried::InDialog,
        &sdp("bob 777 1 IN IP4 192.0.2.2", 20002),
    );
    assert_eq!(o_line(&out), "o=bob 202 2 IN IP4 192.0.2.2");
}

/// A description in a response of 300 or more describes capabilities (RFC
/// 3261 §13.2.1): as written, and the dialog's session is untouched by it.
#[test]
fn a_failure_response_body_stays_outside_the_session() {
    let mut c = call();
    send(
        &mut c,
        "a",
        Author::Leg("b-1"),
        Carried::Opening,
        &sdp("bob 202 1 IN IP4 192.0.2.2", 20000),
    );
    let caps = sdp("gw 909 1 IN IP4 192.0.2.9", 0);
    let carried = Carried::of(&Method::Invite, Some(488), true);
    assert_eq!(send(&mut c, "a", Author::Leg("b-2"), carried, &caps), caps);
    let next = sdp("bob 202 2 IN IP4 192.0.2.2", 20002);
    assert_eq!(send(&mut c, "a", Author::Leg("b-1"), Carried::InDialog, &next), next);
}

/// A stated version at the top of its range has no next one: the description
/// leaves as written — opening the session anew where the stack had stated no
/// version of its own, keeping the dialog's session where it had.
#[test]
fn a_version_with_no_next_one_leaves_the_description_as_written() {
    let top = format!("bob 202 {} IN IP4 192.0.2.2", u64::MAX);
    for restated in [false, true] {
        let mut c = call();
        send(&mut c, "a", Author::Leg("b-1"), Carried::Opening, &sdp(&top, 20000));
        c.a_leg.sdp_session.restated = restated;
        let carol = sdp("carol 303 1 IN IP4 192.0.2.3", 30000);
        assert_eq!(send(&mut c, "a", Author::Leg("b-2"), Carried::InDialog, &carol), carol);
        let author = c.a_leg.sdp_session.session_author.as_deref();
        assert_eq!(author, Some(if restated { "b-1" } else { "b-2" }), "restated={restated}");
    }
}

/// The peer of `leg` sends a `method` request, with or without a
/// description, as the router receives it on the dialog the gate resolves it
/// to: our tag `b`, the peer's `a`.
fn peer_sends(call: &mut Call, leg: &str, method: &str, with_sdp: bool) {
    let body = if with_sdp { sdp("x 1 1 IN IP4 192.0.2.9", 1) } else { String::new() };
    let req = peer_request(method, &body);
    let source = call::DialogId { our_tag: "b".into(), peer_tag: "a".into() };
    super::note_request(call, leg, &req, Some(&source));
}

/// A `method` request of the peer's inside its dialog, carrying `body` as its
/// session description where it is not empty.
fn peer_request(method: &str, body: &str) -> SipRequest {
    let content_type = if body.is_empty() { "" } else { "Content-Type: application/sdp\r\n" };
    let raw = format!(
        "{method} sip:b2bua@192.0.2.100 SIP/2.0\r\nContact: <sip:fixture@192.0.2.99>\r\n\
         Via: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-{method}\r\n\
         From: <sip:a@192.0.2.1>;tag=a\r\nTo: <sip:b@192.0.2.100>;tag=b\r\n\
         Call-ID: c\r\nCSeq: 7 {method}\r\nMax-Forwards: 70\r\n\
         {content_type}Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let SipMessage::Request(req) = CustomParser::new().parse(raw.as_bytes()).unwrap() else {
        panic!("a request")
    };
    req
}

/// The peer of `leg` sends a `method` request this stack relays: received as
/// [`peer_sends`], then pending on the relay target's dialog until its final.
fn peer_relays(call: &mut Call, leg: &str, method: &str, with_sdp: bool) {
    peer_sends(call, leg, method, with_sdp);
    let call::helpers::RelayPeer::Leg { leg_id: target, .. } =
        call::helpers::resolve_relay_peer(call, leg, None)
    else {
        panic!("a relay target");
    };
    let source_call_id = super::leg_ref(call, leg).expect("the sender's leg").call_id.clone();
    let pending = call::RequestRecord {
        source_vias: vec![format!("SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-{method}")],
        source_call_id,
        source_from: "<sip:a@192.0.2.1>;tag=a".into(),
        source_dialog: Some(Box::new(call::DialogId { our_tag: "b".into(), peer_tag: "a".into() })),
        source_to: "<sip:b@192.0.2.100>;tag=b".into(),
        offered_100rel: true,
        offered: with_sdp,
        ..call::RequestRecord::relayed(method, 7, 7)
    };
    call::helpers::update_leg(call, &target, |target| {
        if target.dialogs.confirmed().is_none() {
            target.dialogs.insert(call::Dialog::new("as", "bob", call::DialogState::Confirmed, 1));
        }
        let d = target.dialogs.confirmed_mut().unwrap();
        if pending.is_invite() {
            d.sent_invite = Some(pending);
        } else {
            d.requests.push(pending);
        }
    });
}

/// The peer of `leg` opens an offer/answer exchange with a request carrying a
/// description.
fn peer_offers(call: &mut Call, leg: &str, method: Method) {
    peer_sends(call, leg, method.as_str(), true);
}

/// This stack's own 200 to the peer's PRACK offering audio and video, its
/// answer describing audio alone, answers that offer: it leaves with the
/// offer's two m-lines, the video rejected at port 0 (RFC 3262 §5, RFC 3264
/// §6).
#[test]
fn an_own_answer_to_a_prack_offer_is_laid_on_that_offer() {
    let mut c = call();
    let offer = sdp("alice 1 5 IN IP4 192.0.2.1", 10000) + "m=video 10002 RTP/AVP 96\r\n";
    let request = peer_request("PRACK", &offer);
    let answer = Leaving::description(sdp("b2bua 7 7 IN IP4 192.0.2.9", 20000).into_bytes());
    let rides = Rides::OwnResponse { request: &request, status: 200 };
    let out = continue_on_leg(&mut c, "a", None, Author::Stack, rides, answer, &AsWritten);
    let m_lines: Vec<_> = std::str::from_utf8(&out.body)
        .unwrap()
        .split("\r\n")
        .filter(|l| l.starts_with("m="))
        .map(str::to_string)
        .collect();
    assert_eq!(m_lines, ["m=audio 20000 RTP/AVP 0", "m=video 0 RTP/AVP 96"]);
}

/// A splice of `b-2` onto `a`, the dialog carrying `b-1`'s session.
fn spliced() -> Call {
    let mut c = call();
    send(
        &mut c,
        "a",
        Author::Leg("b-1"),
        Carried::Opening,
        &sdp("bob 202 1 IN IP4 192.0.2.2", 20000),
    );
    send(
        &mut c,
        "a",
        Author::Leg("b-2"),
        Carried::InDialog,
        &sdp("carol 303 1 IN IP4 192.0.2.3", 30000),
    );
    c
}

/// A 2xx repeating the answer a nested UPDATE exchange already gave answers no
/// new offer (RFC 6337 §3.1): the last restatement, unchanged.
#[test]
fn the_final_after_a_nested_exchange_repeats_its_answer() {
    let mut c = spliced();
    let answering = Carried::answering(&Method::Invite, 183);
    peer_offers(&mut c, "a", Method::Invite);
    let early = send(
        &mut c,
        "a",
        Author::Leg("b-2"),
        answering,
        &sdp("carol 303 4 IN IP4 192.0.2.3", 30002),
    );
    assert_eq!(o_line(&early), "o=bob 202 3 IN IP4 192.0.2.2");
    peer_offers(&mut c, "a", Method::Update);
    let update = Carried::answering(&Method::Update, 200);
    let nested =
        send(&mut c, "a", Author::Leg("b-2"), update, &sdp("carol 303 5 IN IP4 192.0.2.3", 30004));
    assert_eq!(o_line(&nested), "o=bob 202 4 IN IP4 192.0.2.2");
    let fin = Carried::answering(&Method::Invite, 200);
    let final_ =
        send(&mut c, "a", Author::Leg("b-2"), fin, &sdp("carol 303 5 IN IP4 192.0.2.3", 30004));
    assert_eq!(final_, nested, "the same answer, the same version");
}

/// Within one exchange, an author that raised its version described something
/// new: the next version.
#[test]
fn a_raised_version_in_the_final_is_a_new_version() {
    let mut c = spliced();
    peer_offers(&mut c, "a", Method::Invite);
    let early = Carried::answering(&Method::Invite, 183);
    send(&mut c, "a", Author::Leg("b-2"), early, &sdp("carol 303 4 IN IP4 192.0.2.3", 30002));
    let fin = Carried::answering(&Method::Invite, 200);
    let final_ =
        send(&mut c, "a", Author::Leg("b-2"), fin, &sdp("carol 303 5 IN IP4 192.0.2.3", 30004));
    assert_eq!(o_line(&final_), "o=bob 202 4 IN IP4 192.0.2.2");
}

/// Each new offer of the peer opens a new exchange: an identical answer to it
/// is a new version still.
#[test]
fn an_identical_answer_to_a_new_offer_is_a_new_version() {
    let mut c = spliced();
    let answer = sdp("carol 303 4 IN IP4 192.0.2.3", 30002);
    for version in 3..6 {
        peer_offers(&mut c, "a", Method::Invite);
        let out = send(
            &mut c,
            "a",
            Author::Leg("b-2"),
            Carried::answering(&Method::Invite, 200),
            &answer,
        );
        assert_eq!(o_line(&out), format!("o=bob 202 {version} IN IP4 192.0.2.2"));
    }
}

/// Each offerless re-INVITE of the peer opens a new exchange whose offer is
/// the final (RFC 3264 §5): the author's unchanged description in it is a new
/// version each time.
#[test]
fn an_unchanged_offer_in_the_final_to_an_offerless_invite_is_a_new_version() {
    let mut c = spliced();
    let offer = sdp("carol 303 4 IN IP4 192.0.2.3", 30002);
    for version in 3..6 {
        peer_sends(&mut c, "a", "INVITE", false);
        let out =
            send(&mut c, "a", Author::Leg("b-2"), Carried::answering(&Method::Invite, 200), &offer);
        assert_eq!(o_line(&out), format!("o=bob 202 {version} IN IP4 192.0.2.2"));
        let answer = sdp("alice 101 2 IN IP4 192.0.2.1", 10002);
        send(&mut c, "b-2", Author::Leg("a"), Carried::InDialog, &answer);
    }
}

/// An offerless re-INVITE's reliable 183 carries the offer, and the PRACK
/// carries the peer's answer to it — no offer of the peer's: the 200 repeating
/// the 183's description is the 183's bytes (RFC 6337 §3.1.1).
#[test]
fn a_prack_answer_opens_no_exchange() {
    let mut c = spliced();
    peer_sends(&mut c, "a", "INVITE", false);
    let offer = sdp("carol 303 5 IN IP4 192.0.2.3", 30002);
    let early =
        send(&mut c, "a", Author::Leg("b-2"), Carried::answering(&Method::Invite, 183), &offer);
    peer_sends(&mut c, "a", "PRACK", true);
    let fin =
        send(&mut c, "a", Author::Leg("b-2"), Carried::answering(&Method::Invite, 200), &offer);
    assert_eq!(fin, early, "the 200 repeats the 183 byte for byte");
}

/// A second INVITE of the peer while its first is still pending is refused
/// (RFC 3261 §14.1) and opens no exchange: the 200 repeating the reliable
/// 183's offer is the 183's bytes (RFC 6337 §3.1.1).
#[test]
fn an_invite_refused_inside_the_peers_open_invite_opens_no_exchange() {
    let mut c = spliced();
    peer_relays(&mut c, "a", "INVITE", false);
    let offer = sdp("carol 303 5 IN IP4 192.0.2.3", 30002);
    let early =
        send(&mut c, "a", Author::Leg("b-2"), Carried::answering(&Method::Invite, 183), &offer);
    peer_sends(&mut c, "a", "INVITE", false);
    peer_sends(&mut c, "a", "PRACK", true);
    let fin =
        send(&mut c, "a", Author::Leg("b-2"), Carried::answering(&Method::Invite, 200), &offer);
    assert_eq!(fin, early, "the 200 repeats the 183 byte for byte");
}

/// The compliant nested exchange (RFC 3311 §5.1): once the reliable 183's
/// offer is answered in the PRACK, the peer's UPDATE offer inside its pending
/// INVITE opens its own exchange, so the author's unchanged answer is a new
/// version; the INVITE's 200 repeating that answer is the UPDATE 200's bytes.
#[test]
fn an_update_after_the_prack_inside_the_peers_open_invite_opens_an_exchange() {
    let mut c = spliced();
    peer_relays(&mut c, "a", "INVITE", false);
    let offer = sdp("carol 303 5 IN IP4 192.0.2.3", 30002);
    let early =
        send(&mut c, "a", Author::Leg("b-2"), Carried::answering(&Method::Invite, 183), &offer);
    assert_eq!(o_line(&early), "o=bob 202 3 IN IP4 192.0.2.2");
    peer_sends(&mut c, "a", "PRACK", true);
    peer_relays(&mut c, "a", "UPDATE", true);
    let update =
        send(&mut c, "a", Author::Leg("b-2"), Carried::answering(&Method::Update, 200), &offer);
    assert_eq!(o_line(&update), "o=bob 202 4 IN IP4 192.0.2.2", "a new exchange");
    let fin =
        send(&mut c, "a", Author::Leg("b-2"), Carried::answering(&Method::Invite, 200), &offer);
    assert_eq!(fin, update, "the 200 repeats the UPDATE's answer");
}

/// An UPDATE offer of the peer while the reliable 183's offer awaits its PRACK
/// breaks RFC 3311 §5.1. The call does not record whether that 183's
/// description is an offer, so the UPDATE opens an exchange: the 200
/// repeating the 183's description is a new version, which RFC 3264 §8
/// permits.
#[test]
fn an_update_before_the_prack_opens_an_exchange() {
    let mut c = spliced();
    peer_relays(&mut c, "a", "INVITE", false);
    let offer = sdp("carol 303 5 IN IP4 192.0.2.3", 30002);
    send(&mut c, "a", Author::Leg("b-2"), Carried::answering(&Method::Invite, 183), &offer);
    peer_relays(&mut c, "a", "UPDATE", true);
    peer_sends(&mut c, "a", "PRACK", true);
    let fin =
        send(&mut c, "a", Author::Leg("b-2"), Carried::answering(&Method::Invite, 200), &offer);
    assert_eq!(o_line(&fin), "o=bob 202 4 IN IP4 192.0.2.2");
}

/// An UPDATE offer of the peer inside its own pending INVITE whose offer no
/// reliable provisional answered overlaps that offer (RFC 3311 §5.2) and opens
/// no exchange, whether or not the INVITE offered `100rel`.
#[test]
fn an_update_inside_the_peers_open_offer_invite_opens_no_exchange() {
    let mut c = spliced();
    peer_relays(&mut c, "a", "INVITE", true);
    let opened = c.a_leg.sdp_facts.exchanges_opened;
    peer_sends(&mut c, "a", "UPDATE", true);
    assert_eq!(c.a_leg.sdp_facts.exchanges_opened, opened);
}

/// Once a reliable provisional shown on the peer's face carried the answer to
/// its INVITE's offer, its UPDATE offer is the legal nesting of RFC 3311 §5.1
/// and opens an exchange.
#[test]
fn an_update_after_a_reliable_answer_to_the_peers_invite_opens_an_exchange() {
    let mut c = spliced();
    peer_relays(&mut c, "a", "INVITE", true);
    let (ladder, responder) = (call::Ladder::Acknowledged, call::ResponderAck::RelayedPrack);
    let mut shown =
        call::testkit::shown_provisional("b-2", "carol", 7, 1, "b", 1, ladder, responder);
    shown.responder_sdp = true;
    shown.shown.as_mut().expect("shown").carried_sdp = true;
    c.provisionals.push(shown);
    let opened = c.a_leg.sdp_facts.exchanges_opened;
    peer_sends(&mut c, "a", "UPDATE", true);
    assert_eq!(c.a_leg.sdp_facts.exchanges_opened, opened + 1);
}

/// A second UPDATE offer of the peer while its first is pending (RFC 3311
/// §5.2) opens no exchange.
#[test]
fn an_update_inside_the_peers_open_update_opens_no_exchange() {
    let mut c = spliced();
    peer_relays(&mut c, "a", "UPDATE", true);
    let opened = c.a_leg.sdp_facts.exchanges_opened;
    peer_sends(&mut c, "a", "UPDATE", true);
    assert_eq!(c.a_leg.sdp_facts.exchanges_opened, opened);
}

/// The final to the peer's re-INVITE repeating the description the author
/// already offered in a nested UPDATE is that description again: the stored
/// bytes, the same version (RFC 6337 §3.1).
#[test]
fn a_final_repeating_the_authors_nested_offer_repeats_its_restatement() {
    let mut c = spliced();
    peer_offers(&mut c, "a", Method::Invite);
    send(
        &mut c,
        "a",
        Author::Leg("b-2"),
        Carried::answering(&Method::Invite, 183),
        &sdp("carol 303 4 IN IP4 192.0.2.3", 30002),
    );
    let offer = sdp("carol 303 5 IN IP4 192.0.2.3", 30004);
    let update = send(&mut c, "a", Author::Leg("b-2"), Carried::InDialog, &offer);
    let fin =
        send(&mut c, "a", Author::Leg("b-2"), Carried::answering(&Method::Invite, 200), &offer);
    assert_eq!(fin, update, "the same description, the same version");
}

/// Leg `b-1` unconfirmed, opened by the caller's INVITE (`alice 1 1`), with
/// the early dialogs `f1` and `f2`.
fn forked() -> Call {
    let mut c = call();
    let leg = &mut c.b_legs[0];
    call::testkit::stage_leg(leg, LegState::Early);
    leg.invite = Some(call::RequestRecord::dialled(1, None, call::OutboundInvite::new("as", 0)));
    leg.dialogs = ["f1", "f2"]
        .into_iter()
        .map(|tag| call::Dialog::new("as", tag, call::DialogState::Early, 1))
        .collect();
    let opening = sdp("alice 1 1 IN IP4 192.0.2.1", 10000);
    send(&mut c, "b-1", Author::Leg("a"), Carried::Opening, &opening);
    c
}

/// The stack's own answer inside `f1` of `b-1`, stating `origin`.
fn answer_in_f1(c: &mut Call, origin: &str) -> String {
    in_f1(c, Author::Stack, Carried::InDialog, &sdp(origin, 10000))
}

/// A description of the stack's own that already states the next version of
/// the dialog's session leaves as written, and the author's next description
/// is restated above it, early dialog or not.
#[test]
fn a_stack_description_stating_the_next_version_leaves_as_written() {
    let mut c = forked();
    let answer = answer_in_f1(&mut c, "alice 1 2 IN IP4 192.0.2.1");
    assert_eq!(answer, sdp("alice 1 2 IN IP4 192.0.2.1", 10000), "not restated a second time");
    assert_eq!(
        answer_in_f1(&mut c, "alice 1 3 IN IP4 192.0.2.1"),
        sdp("alice 1 3 IN IP4 192.0.2.1", 10000)
    );
    let reoffer = sdp("alice 1 2 IN IP4 192.0.2.1", 10002);
    let relayed = in_f1(&mut c, Author::Leg("a"), Carried::InDialog, &reoffer);
    assert_eq!(o_line(&relayed), "o=alice 1 4 IN IP4 192.0.2.1");
}

/// What the stack states inside one early dialog is that dialog's: the leg and
/// the other early dialogs keep the opening state, and the dialog that
/// confirms hands its own to the leg.
#[test]
fn each_early_dialog_keeps_its_own_session() {
    let mut c = forked();
    answer_in_f1(&mut c, "alice 1 2 IN IP4 192.0.2.1");
    let leg = &c.b_legs[0];
    assert_eq!(leg.sdp_session.sent_origin.as_deref(), Some("alice 1 1 IN IP4 192.0.2.1"));
    assert_eq!(next_origin_in_dialog(leg, "f1").as_deref(), Some("alice 1 3 IN IP4 192.0.2.1"));
    assert_eq!(next_origin_in_dialog(leg, "f2").as_deref(), Some("alice 1 2 IN IP4 192.0.2.1"));

    let mut other = c.clone();
    adopt_confirmed_dialog(&mut other.b_legs[0], "f2");
    call::testkit::stage_leg(&mut other.b_legs[0], LegState::Confirmed);
    let reoffer = sdp("alice 1 2 IN IP4 192.0.2.1", 10002);
    assert_eq!(
        send(&mut other, "b-1", Author::Leg("a"), Carried::InDialog, &reoffer),
        reoffer,
        "f2 never saw a version of the stack's: the caller's own continues",
    );

    adopt_confirmed_dialog(&mut c.b_legs[0], "f1");
    call::testkit::stage_leg(&mut c.b_legs[0], LegState::Confirmed);
    let restated = send(&mut c, "b-1", Author::Leg("a"), Carried::InDialog, &reoffer);
    assert_eq!(
        o_line(&restated),
        "o=alice 1 3 IN IP4 192.0.2.1",
        "above the stack's version in f1"
    );
}

/// Once `f2` confirmed and its session went on, a description composed on the
/// retired `f1` is one above what `f1` holds, under the author's origin and
/// under one this stack owns, and one composed on `f2` is above the leg's.
#[test]
fn a_retired_fork_continues_its_own_session_once_its_sibling_confirmed() {
    let owned = |origin: &str| call::OwnedSent { origin: origin.into(), digest: 0 };
    let mut c = forked();
    answer_in_f1(&mut c, "alice 1 2 IN IP4 192.0.2.1");
    let leg = &mut c.b_legs[0];
    adopt_confirmed_dialog(leg, "f2");
    call::testkit::stage_leg(leg, LegState::Confirmed);
    leg.sdp_session.sent_origin = Some("alice 1 5 IN IP4 192.0.2.1".into());
    leg.sdp_session.owned = Some(owned("- 9 5 IN IP4 198.51.100.1"));
    for dialog in leg.dialogs.iter_mut() {
        if let Some(own) = dialog.sdp_session.as_mut() {
            own.owned = Some(owned("- 9 2 IN IP4 198.51.100.1"));
        }
    }
    let next = |tag: &str| {
        let dialog = call::helpers::callee_dialog(leg, tag).expect("the fork's dialog");
        (next_origin_on(leg, dialog), next_owned_origin_on(leg, dialog))
    };
    let (retired, retired_owned) = next("f1");
    assert_eq!(retired.as_deref(), Some("alice 1 3 IN IP4 192.0.2.1"));
    assert_eq!(retired_owned.as_deref(), Some("- 9 3 IN IP4 198.51.100.1"));
    let (confirmed, confirmed_owned) = next("f2");
    assert_eq!(confirmed.as_deref(), Some("alice 1 6 IN IP4 192.0.2.1"));
    assert_eq!(confirmed_owned.as_deref(), Some("- 9 6 IN IP4 198.51.100.1"));
}

/// A late answer to the caller's UPDATE from `f1`, a fork that lost, continues
/// her session and leaves what `b-1`'s peer last described on the confirmed
/// `f2` in place: her answer to an offer made there is laid by it (RFC 3264
/// §6).
#[test]
fn a_retired_forks_answer_leaves_the_confirmed_peers_description() {
    let mut c = forked();
    adopt_confirmed_dialog(&mut c.b_legs[0], "f2");
    call::testkit::stage_leg(&mut c.b_legs[0], LegState::Confirmed);
    let confirmed = sdp("bob 202 1 IN IP4 192.0.2.2", 20000);
    send(&mut c, "a", Author::Leg("b-1"), Carried::Opening, &confirmed);
    let described = c.b_legs[0].sdp_facts.peer_described.clone();
    assert!(described.is_some());

    let f1 = call::DialogId { our_tag: "as".into(), peer_tag: "f1".into() };
    let caller = call::DialogId { our_tag: "b".into(), peer_tag: "a".into() };
    let record = call::RequestRecord::relayed("UPDATE", 7, 7);
    let rides = Rides::RelayedResponse { record: &record, status: 200, answered_on: &f1 };
    let late = Leaving::description(sdp("eve 404 1 IN IP4 192.0.2.4", 40000).into_bytes());
    let author = Author::Leg("b-1");
    let out = continue_from_retired(&mut c, "a", &caller, author, rides, late, &AsWritten);
    assert_eq!(
        o_line(std::str::from_utf8(&out.body).unwrap()),
        "o=bob 202 2 IN IP4 192.0.2.2",
        "one above what she holds",
    );
    assert_eq!(c.b_legs[0].sdp_facts.peer_described, described);
}

/// A relayed early-dialog exchange keeps the dialog's state current: the
/// caller's bodiless PRACK and her 200 answering the callee's UPDATE both
/// cross `f1`, and `f1` confirming leaves the leg on what she last stated.
#[test]
fn a_relayed_early_exchange_survives_confirmation() {
    let mut c = forked();
    in_f1(&mut c, Author::Leg("a"), Carried::InDialog, "");
    let answer = sdp("alice 1 2 IN IP4 192.0.2.1", 10002);
    let out = in_f1(&mut c, Author::Leg("a"), Carried::answering(&Method::Update, 200), &answer);
    assert_eq!(out, answer);
    adopt_confirmed_dialog(&mut c.b_legs[0], "f1");
    assert_eq!(
        c.b_legs[0].sdp_session.sent_origin.as_deref(),
        Some("alice 1 2 IN IP4 192.0.2.1"),
        "the leg holds what the caller last stated in f1",
    );
}

/// What crosses one early dialog stays that dialog's: the caller's answer
/// relayed into `f1` is not what `f2` confirms with.
#[test]
fn a_relayed_description_does_not_leak_into_another_fork() {
    let mut c = forked();
    let answer = sdp("alice 1 2 IN IP4 192.0.2.1", 10002);
    in_f1(&mut c, Author::Leg("a"), Carried::answering(&Method::Update, 200), &answer);
    adopt_confirmed_dialog(&mut c.b_legs[0], "f2");
    assert_eq!(
        c.b_legs[0].sdp_session.sent_origin.as_deref(),
        Some("alice 1 1 IN IP4 192.0.2.1"),
        "f2 only ever saw the opening INVITE",
    );
}

/// On a confirmed dialog a stack description is restated whatever version it
/// states: one at the next version but with fewer streams than the dialog
/// holds keeps the missing slot rejected in place (RFC 3264 §8), instead of
/// leaving as written.
#[test]
fn a_confirmed_dialog_restates_a_stack_description_at_the_next_version() {
    let mut c = call();
    let two = "v=0\r\no=alice 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\nm=video 10002 RTP/AVP 96\r\n";
    send(&mut c, "b-1", Author::Leg("a"), Carried::Opening, two);
    let out = send(
        &mut c,
        "b-1",
        Author::Stack,
        Carried::InDialog,
        &sdp("alice 1 2 IN IP4 192.0.2.1", 10000),
    );
    assert_eq!(o_line(&out), "o=alice 1 2 IN IP4 192.0.2.1");
    assert!(out.ends_with("m=audio 10000 RTP/AVP 0\r\nm=video 0 RTP/AVP 96\r\n"), "{out}");
}

#[path = "sdp_session_break_tests.rs"]
mod breaks;

#[path = "sdp_session_caller_tests.rs"]
mod caller;

#[path = "sdp_session_composed_tests.rs"]
mod composed;

#[path = "sdp_session_form_tests.rs"]
mod form;

#[path = "sdp_session_order_tests.rs"]
mod order;

#[path = "sdp_session_framed_tests.rs"]
mod framed;
