//! A non-2xx final to an INVITE another owner sent (ADR-0055 §8), or this node
//! before it restarted, reaches this node on a call it holds: its transaction
//! layer holds no client transaction of the INVITE and sent no ACK, so the
//! turn ACKs it hop by hop from the verified via-extension (RFC 3261
//! §17.1.1.3, ADR-0055 §12). A final the layer matched draws no ACK of the
//! turn's, nor does one whose extension does not verify.

use b2bua_sdk::config::Front;
use b2bua_sdk::event::CallEvent;
use call::{Call, Dialog, DialogState, Direction, LegState};
use sip_message::header::{HeaderName, HeaderValue};
use sip_message::parser::custom::CustomParser;
use sip_message::SipParser;

use crate::config::B2buaConfig;
use crate::effects::{HandlerResult, OutboundBody, QuietTurn};
use crate::initial_invite::build_initial_call;
use crate::obligations::ObligationSet;
use crate::rule_chain::{quiet_turn, rule_chain_turn, Framework, TurnInput};
use crate::rules::default_rules;
use crate::stack_identity::{build_call_via, RequestFacts, StackIdentityOpts};
use crate::test_call::{invite, src, turn};

#[path = "unheld_final_landing_tests.rs"]
mod landing;
#[path = "unheld_final_path_tests.rs"]
mod path;

fn key() -> sip_ids::SigningKey {
    sip_ids::SigningKey::new(&[9u8; 32]).expect("a 32-byte key")
}

fn config() -> B2buaConfig {
    B2buaConfig {
        self_ordinal: "w0".into(),
        sip_local_ip: "127.0.0.1".into(),
        sip_local_port: 5091,
        cluster_key: Some(key()),
        ..B2buaConfig::default()
    }
}

/// The callee the other owner dialled.
const CALLEE_URI: &str = "sip:carol@192.0.2.3:5070";

/// A call `w0` serves, holding the callee leg `c-1` its backup `w1` dialled,
/// ended by the CANCEL that leg's INVITE drew.
fn call_with_an_ended_dial() -> Call {
    let mut call = build_initial_call(
        &invite("unheld-final"),
        src(),
        &config(),
        &mut sip_ids::TurnIds::fixed(1),
        0,
    );
    let mut leg = call::testkit::dialled_leg("c-1", "w1-tag");
    if let Some(record) = leg.invite.as_mut() {
        record.relayed_by = call::RelayOwner::new("w1", "w1-boot-1");
    }
    call::testkit::stage_leg(&mut leg, LegState::Terminated);
    call::helpers::add_b_leg(&mut call, leg);
    call
}

/// The CSeq of the INVITE that dialled `c-1`, and of a re-INVITE on it.
const DIAL: u32 = 1;
const REINVITE: u32 = 2;

/// The callee's 487 to the INVITE sent on `c-1` from `sender` at `cseq`, the
/// via-extension signed under `k`.
fn refused(call: &Call, sender: (&str, u16), cseq: u32, k: &sip_ids::SigningKey) -> CallEvent {
    refused_on(call, "c-1", sender, cseq, k)
}

/// [`refused`], the INVITE sent on `leg`.
fn refused_on(
    call: &Call,
    leg: &str,
    sender: (&str, u16),
    cseq: u32,
    k: &sip_ids::SigningKey,
) -> CallEvent {
    let facts = RequestFacts { method: "INVITE", uri: CALLEE_URI, route: "", offer: true };
    let via = build_call_via(
        &StackIdentityOpts {
            transport: sip_message::Transport::Udp,
            local_ip: sender.0,
            local_port: sender.1,
            call_ref: &call.call_ref,
            leg,
            incarnation_mark: call.incarnation_mark(),
            is_emergency: false,
            backup: Some("w1"),
            primary: Some("w0"),
            request: Some((facts, k)),
        },
        "z9hG4bKdialled".to_string(),
    );
    let raw = format!(
        "SIP/2.0 487 Request Terminated\r\nVia: {}\r\nFrom: <sip:svc@127.0.0.2>;tag=w1-tag\r\n\
         To: <sip:carol@192.0.2.3>;tag=caroltag\r\nCall-ID: c-1-call-id\r\nCSeq: {cseq} INVITE\r\n\
         Content-Length: 0\r\n\r\n",
        via.to_wire()
    );
    CallEvent::sip(CustomParser::new().parse(raw.as_bytes()).expect("a response"), src())
}

/// The turn `call` takes on the callee's 487 to its dial, sent from `sender`,
/// `matched_client_txn` as the layer read it.
fn turn_on_the_487(call: Call, sender: (&str, u16), matched_client_txn: bool) -> HandlerResult {
    let event = refused(&call, sender, DIAL, &key());
    turn_on(call, &event, matched_client_txn)
}

/// The turn `call` takes on `event`, a final to `c-1`'s INVITE.
fn turn_on(call: Call, event: &CallEvent, matched_client_txn: bool) -> HandlerResult {
    turn_of(&config(), call, ("c-1", Direction::FromB), event, matched_client_txn)
}

/// The turn `call` takes under `config` on `event`, a final to an INVITE sent
/// on `leg`.
fn turn_of(
    config: &B2buaConfig,
    call: Call,
    (leg, direction): (&str, Direction),
    event: &CallEvent,
    matched_client_txn: bool,
) -> HandlerResult {
    let rules = default_rules();
    let obligations = ObligationSet::core();
    let fw = Framework { config, rules: &rules, obligations: &obligations };
    let call_ref = call.call_ref.clone();
    let input = TurnInput {
        event,
        call_ref: &call_ref,
        source_leg_id: leg,
        direction,
        resolved: Default::default(),
        matched_client_txn,
        now_ms: 1_000,
        owners: Default::default(),
    };
    rule_chain_turn(&fw, call, input, &mut turn(1)).expect("the turn crosses no cap")
}

/// The Request-URIs of the ACKs the turn on the callee's 487, sent from
/// `sender`, sends or hands the book as unheld answers, `matched_client_txn`
/// as the layer read it.
fn acks_sent(sender: (&str, u16), matched_client_txn: bool) -> Vec<String> {
    acks_of(&turn_on_the_487(call_with_an_ended_dial(), sender, matched_client_txn))
}

/// The Request-URIs of the ACKs `result` sends or hands the book.
fn acks_of(result: &HandlerResult) -> Vec<String> {
    let unheld = result.effects.unheld.iter().flat_map(|a| std::iter::once(&a.ack).chain(&a.bye));
    result
        .effects
        .outbound
        .iter()
        .chain(unheld)
        .filter_map(|e| match &e.body {
            OutboundBody::Request(r) if r.method().as_str() == "ACK" => {
                Some(r.request_uri().text().into_owned())
            }
            _ => None,
        })
        .collect()
}

/// The other owner, `w1`.
const OTHER: (&str, u16) = ("127.0.0.2", 5092);
/// This node, `w0`.
const THIS: (&str, u16) = ("127.0.0.1", 5091);

#[test]
fn an_unmatched_non_2xx_to_another_owners_dial_is_acked_from_its_extension() {
    assert_eq!(acks_sent(OTHER, false), vec![CALLEE_URI.to_string()]);
}

#[test]
fn a_non_2xx_the_layer_matched_draws_no_second_ack() {
    assert_eq!(acks_sent(OTHER, true), Vec::<String>::new());
    assert_eq!(acks_sent(THIS, true), Vec::<String>::new());
}

#[test]
fn an_unmatched_non_2xx_to_this_nodes_reinvite_is_acked_from_its_extension() {
    let call = call_with_an_ended_dial();
    let event = refused(&call, THIS, REINVITE, &key());
    assert_eq!(acks_of(&turn_on(call, &event, false)), vec![CALLEE_URI.to_string()]);
}

#[test]
fn an_unmatched_non_2xx_to_this_nodes_own_dial_draws_no_ack() {
    assert_eq!(acks_sent(THIS, false), Vec::<String>::new());
}

#[test]
fn an_unmatched_non_2xx_no_worker_signed_draws_no_ack() {
    let forged = sip_ids::SigningKey::new(&[7u8; 32]).expect("a 32-byte key");
    for (sender, cseq) in [(OTHER, DIAL), (THIS, REINVITE)] {
        let call = call_with_an_ended_dial();
        let event = refused(&call, sender, cseq, &forged);
        assert_eq!(acks_of(&turn_on(call, &event, false)), Vec::<String>::new());
    }
}

/// Where the front proxy is.
const PROXY: (&str, u16) = ("192.0.2.80", 5080);
/// The two routes the front proxy recorded.
const BY_THE_PROXY: [&str; 2] =
    ["<sip:192.0.2.80:5080;outbound;lr>", "<sip:192.0.2.80:5080;e=0;lr>"];
/// Two loose routers past a node with no front proxy.
const LOOSE: [&str; 2] = ["<sip:192.0.2.50:5062;lr>", "<sip:192.0.2.51;lr>"];

/// [`call_with_an_ended_dial`], its leg `leg` holding the dialog the 487 names
/// in `state`, routed by `routes`, its remote target moved since [`CALLEE_URI`].
fn call_with_a_dialog(leg: &str, state: DialogState, routes: &[&str]) -> Call {
    let mut call = call_with_an_ended_dial();
    let mut dialog = Dialog::new("w1-tag", "caroltag", state, i64::from(REINVITE));
    dialog.remote_target = "sip:carol@192.0.2.99".into();
    dialog.route_set = routes.iter().map(|r| r.to_string()).collect();
    call::helpers::update_leg(&mut call, leg, |l| l.dialogs.insert(dialog));
    call
}

/// The Request-URI, the Route rows and the destination of the one unheld ACK a
/// node behind `front` sends for the 487 to the INVITE numbered `cseq` that
/// `sender` sent on `leg` of `call`.
fn ack_path(
    front: Front,
    call: Call,
    leg: (&str, Direction),
    (sender, cseq): ((&str, u16), u32),
) -> (String, Vec<String>, (String, u16)) {
    let config = B2buaConfig { front, ..config() };
    let event = refused_on(&call, leg.0, sender, cseq, &key());
    let result = turn_of(&config, call, leg, &event, false);
    let [answer] = result.effects.unheld.as_slice() else {
        panic!("one unheld answer: {:?}", result.effects.unheld)
    };
    let OutboundBody::Request(ack) = &answer.ack.body else { panic!("a request") };
    let routes = ack.raw(HeaderName::Route).map(str::to_string).collect();
    (ack.request_uri().text().into_owned(), routes, answer.ack.destination.clone())
}

fn proxied() -> Front {
    Front::single_face(PROXY.0, PROXY.1)
}

fn at((host, port): (&str, u16)) -> (String, u16) {
    (host.to_string(), port)
}

/// The two legs a re-INVITE is sent on.
const LEGS: [(&str, Direction); 2] = [("a", Direction::FromA), ("c-1", Direction::FromB)];

/// The ACK of a refused re-INVITE states the Request-URI the INVITE had and
/// its dialog's route set, one row per route, and goes to its next hop (RFC
/// 3261 §17.1.1.2, §17.1.1.3), whichever node sent the INVITE and whichever
/// leg it went on.
#[test]
fn a_reinvite_on_a_held_dialog_is_acked_on_its_route_set() {
    for leg in LEGS {
        for sender in [THIS, OTHER] {
            let held = |routes| call_with_a_dialog(leg.0, DialogState::Confirmed, routes);
            assert_eq!(
                ack_path(proxied(), held(&BY_THE_PROXY), leg, (sender, REINVITE)),
                (CALLEE_URI.into(), BY_THE_PROXY.map(String::from).to_vec(), at(PROXY)),
                "behind the front proxy, on {leg:?} from {sender:?}"
            );
            assert_eq!(
                ack_path(Front::Standalone, held(&LOOSE), leg, (sender, REINVITE)),
                (CALLEE_URI.into(), LOOSE.map(String::from).to_vec(), at(("192.0.2.50", 5062))),
                "with no front proxy, on {leg:?} from {sender:?}"
            );
        }
    }
}

/// A strict first route is the Request-URI, and the remote target the INVITE
/// had the last route (RFC 3261 §12.2.1.1).
#[test]
fn a_reinvite_on_a_strict_route_set_is_acked_as_it_left() {
    let strict = ["<sip:192.0.2.60:5064>", "<sip:192.0.2.51;lr>"];
    let call = call_with_a_dialog("c-1", DialogState::Confirmed, &strict);
    let routes = vec![strict[1].to_string(), format!("<{CALLEE_URI}>")];
    assert_eq!(
        ack_path(Front::Standalone, call, LEGS[1], (THIS, REINVITE)),
        ("sip:192.0.2.60:5064".into(), routes, at(("192.0.2.60", 5064)))
    );
}

/// The INVITE that dialled the leg left before the dialog its 18x opened, and
/// so without its route set: its 487 is ACKed from the extension.
#[test]
fn another_owners_dial_refused_on_an_early_dialog_is_acked_from_its_extension() {
    let call = call_with_a_dialog("c-1", DialogState::Early, &BY_THE_PROXY);
    assert_eq!(
        ack_path(proxied(), call, LEGS[1], (OTHER, DIAL)),
        (CALLEE_URI.into(), vec!["<sip:192.0.2.80:5080;lr>".to_string()], at(PROXY))
    );
}

/// The second home of a node of two homes, its first `127.0.0.1:5091`.
const OUTER: (&str, u16) = ("198.51.100.10", 5080);

/// The turn of a node of two homes on the callee's 487 to a re-INVITE sent from `sender`,
/// arriving on its second home, unmatched by the layer.
fn turn_on_the_outer_home(sender: (&str, u16)) -> HandlerResult {
    let home = |name: &str, ip: &str, port| b2bua_sdk::config::Home {
        transport: sip_message::Transport::Udp,
        name: name.into(),
        ip: ip.parse().expect("an address"),
        port,
        contact_host: None,
        contact_port: None,
        realm: None,
    };
    let (outer, inner) = (home("outer", OUTER.0, OUTER.1), home("inner", "127.0.0.1", 5091));
    let config = B2buaConfig { homes: vec![inner, outer], ..config() };
    let rules = default_rules();
    let obligations = ObligationSet::core();
    let fw = Framework { config: &config, rules: &rules, obligations: &obligations };
    let call = call_with_an_ended_dial();
    let mut event = refused(&call, sender, REINVITE, &key());
    if let CallEvent::Sip { home, .. } = &mut event {
        *home = 1;
    }
    let call_ref = call.call_ref.clone();
    let input = TurnInput {
        event: &event,
        call_ref: &call_ref,
        source_leg_id: "c-1",
        direction: Direction::FromB,
        resolved: Default::default(),
        matched_client_txn: false,
        now_ms: 1_000,
        owners: Default::default(),
    };
    rule_chain_turn(&fw, call, input, &mut turn(1)).expect("the turn crosses no cap")
}

/// On a node of two homes, the ACK of a non-2xx whose Via names the second home
/// states that home, the one its INVITE left from (RFC 3261 §17.1.1.3,
/// ADR-0080).
#[test]
fn the_ack_of_a_non_2xx_whose_via_names_another_home_states_that_home() {
    let result = turn_on_the_outer_home(OUTER);
    let [answer] = result.effects.unheld.as_slice() else {
        panic!("one unheld answer: {:?}", result.effects.unheld)
    };
    let OutboundBody::Request(ack) = &answer.ack.body else { panic!("a request") };
    assert_eq!(ack.method().as_str(), "ACK");
    assert_eq!(ack.top_via().host_port(), OUTER);
}

/// A copy of the 487 on the call that took its first arrival leaves the body
/// as it read it: the turn persists quietly when the shell's book absorbed
/// its answer whole (ADR-0063 §2), and is a write while the answer is pending
/// or once the book sent its ACK.
#[test]
fn a_copy_whose_unheld_answer_the_book_absorbed_persists_quietly() {
    let first = turn_on_the_487(call_with_an_ended_dial(), OTHER, false);
    let mut copy = turn_on_the_487(first.call, OTHER, false);
    assert_eq!(copy.effects.unheld.len(), 1, "the copy draws its unheld answer");
    assert_eq!(quiet_turn::class(&copy), None, "its answer pending: a write");
    let answer = copy.effects.unheld.pop().expect("the answer");
    assert_eq!(quiet_turn::class(&copy), Some(QuietTurn::AbsorbedCopy), "absorbed: quiet");
    copy.effects.outbound.push(answer.ack);
    assert_eq!(quiet_turn::class(&copy), None, "its ACK sent: a write");
}
