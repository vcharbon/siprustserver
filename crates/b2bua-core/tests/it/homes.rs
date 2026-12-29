//! What a turn writes of the node for a leg of the second home (ADR-0080):
//! bob's leg dialled on the node's outer home, each description this stack
//! answers on that leg's account states the outer home's address, and an
//! answer drawn by a 2xx no leg of the record holds states the address of
//! the home the 2xx arrived on.

use b2bua_core::config::B2buaConfig;
use b2bua_core::turn_driver::{Driver, Session, Step};
use b2bua_sdk::config::Home;
use sip_ids::SigningKey;
use sip_message::{Method, SipRequest};

use crate::calls::{bridged, ringing};
use crate::services::{reinvite_release, reinvites, releases};

/// The outer home's address: the second home of the node.
const OUTER: &str = "198.51.100.10";

/// `config` serving its own address as the inner home and [`OUTER`] as the
/// outer one.
fn two_homes(config: &mut B2buaConfig) {
    let home = |name: &str, ip: &str, port| Home {
        transport: sip_message::Transport::Udp,
        name: name.into(),
        ip: ip.parse().expect("an address"),
        port,
        contact_host: None,
        contact_port: None,
        realm: None,
    };
    let inner = home("inner", &config.sip_local_ip, config.sip_local_port);
    config.homes = vec![inner, home("outer", OUTER, 5080)];
}

/// `driver` on a node of two homes, bob's leg dialled on the outer one.
fn bob_on_outer(driver: Driver) -> Driver {
    driver
        .with_config(two_homes)
        .with_route(|r| r.destination = r.destination.clone().on_home("outer"))
}

/// The address of every `c=` line of `req`'s description (RFC 4566 §5.7).
fn connections(req: &SipRequest) -> Vec<String> {
    let text = String::from_utf8_lossy(req.body()).into_owned();
    text.lines().filter_map(|l| l.strip_prefix("c=IN IP4 ")).map(|a| a.trim().to_string()).collect()
}

/// The one ACK the last turn of `call` sends bob.
fn ack_to_bob(call: &Session<'_>) -> SipRequest {
    let turn = call.turns().last().expect("a turn");
    turn.request_to("b-1", "ACK").expect("an ACK to bob")
}

/// The callee's 2xx to a re-INVITE another owner sent on the early dialog
/// the record holds (`evidence-final`): its ACK, on this stack's own
/// account, answers the 2xx's description from the outer home.
#[test]
fn an_evidence_ack_on_the_outer_home_states_its_address() {
    let driver = bob_on_outer(Driver::new());
    let mut call = ringing(&driver);
    call.lose([Step::Answers("b-1", 200), Step::AliceAcks, Step::Sends("a", Method::Invite)]);
    let turn = call.turned(Step::AnswersLast("b-1", Method::Invite, 200));
    assert_eq!(turn.rule, Some("evidence-final"));
    let ack = ack_to_bob(&call);
    assert!(!ack.body().is_empty(), "the ACK answers the 2xx's description");
    assert_eq!(connections(&ack), vec![OUTER.to_string()]);
}

/// A 2xx to this stack's own re-INVITE, carrying the offer, after a BYE
/// ended the dialog (`ack-2xx-on-ended-dialog`): its ACK rejects every
/// stream from the outer home.
#[test]
fn an_ended_dialogs_2xx_on_the_outer_home_is_answered_from_its_address() {
    let driver = bob_on_outer(Driver::new().with_rule(reinvite_release()));
    let mut call = bridged(&driver);
    call.run([reinvites("b-1", None), releases("b-1")]);
    let turn = call.turned(Step::AnswersHeard("b-1", Method::Invite, 1, 200));
    assert_eq!(turn.rule, Some("ack-2xx-on-ended-dialog"));
    let ack = ack_to_bob(&call);
    assert!(String::from_utf8_lossy(ack.body()).contains("m=audio 0 "), "every stream rejected");
    assert_eq!(connections(&ack), vec![OUTER.to_string()]);
}

/// alice made no offer and ACKs bob's offering 2xx with no answer: the ACK
/// relayed to bob answers his offer rejecting every stream, from the outer
/// home (RFC 3264 §6).
#[test]
fn a_bare_caller_ack_of_an_outer_offer_is_answered_from_its_address() {
    let driver = bob_on_outer(Driver::new().with_offerless_caller());
    let mut call = ringing(&driver);
    call.run([Step::Answers("b-1", 200)]);
    call.turned(Step::AliceAcks);
    let ack = ack_to_bob(&call);
    assert!(String::from_utf8_lossy(ack.body()).contains("m=audio 0 "), "every stream rejected");
    assert_eq!(connections(&ack), vec![OUTER.to_string()]);
}

/// alice made no offer and supports 100rel; bob's reliable 183 offers and his
/// 2xx confirms the dialog before alice's PRACK, so his offer is left to the
/// ACK; alice ACKs with no answer: the PRACK owed to bob answers his offer
/// rejecting every stream, from the outer home (RFC 3262 §5, RFC 3264 §6).
#[test]
fn a_prack_left_to_a_bare_ack_on_the_outer_home_answers_from_its_address() {
    let caller =
        Driver::new().with_offerless_caller().with_caller_lines(&[("Supported", "100rel")]);
    let driver = bob_on_outer(caller);
    let mut call = ringing(&driver);
    call.run([Step::AnswersReliably("b-1", 183), Step::Answers("b-1", 200)]);
    let turn = call.turned(Step::AliceAcks);
    let prack = turn.request_to("b-1", "PRACK").expect("the PRACK owed to bob");
    assert!(String::from_utf8_lossy(prack.body()).contains("m=audio 0 "), "every stream rejected");
    assert_eq!(connections(&prack), vec![OUTER.to_string()]);
}

/// The `/call/refer` consult allowing bob's transfer to carol.
fn allowed() -> Step {
    let target = serde_json::json!({"destination": {"host": "127.0.0.1", "port": 5071}});
    Step::ReferAnswers { outcome: "allow", payload: target }
}

/// A 2xx whose signed via-extension names a leg the record lacks
/// (`evidence-unknown-leg-2xx`), arriving on the outer home: ACKed and BYEd
/// on that home's Via.
#[test]
fn a_2xx_of_a_leg_the_record_lacks_on_the_outer_home_is_answered_on_its_via() {
    let key = SigningKey::new(&[7u8; 32]).expect("a key");
    let driver = Driver::new().with_config(two_homes).with_config(|c| c.cluster_key = Some(key));
    let mut call = bridged(&driver);
    call.lose([Step::Sends("b-1", Method::Refer), allowed()]);
    call.arriving_on(1);
    let turn = call.turned(Step::Answers("b-2", 200));
    assert_eq!(turn.rule, Some("evidence-unknown-leg-2xx"));
    let sent = turn.requests_to("b-2");
    let vias: Vec<String> = sent.iter().map(|r| r.top_via().host_port().0.to_string()).collect();
    assert_eq!(vias, [OUTER, OUTER], "the ACK and the BYE on the outer home's Via");
}
