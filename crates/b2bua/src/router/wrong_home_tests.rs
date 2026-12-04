//! Which home a message under a Call-ID, or bearing a call mark, belongs to
//! on a node of two homes: a request or a response the SIP index found by
//! its Call-ID alone, one whose mark names a leg, a Call-ID no leg holds, a
//! mark naming no leg, and a leg no longer live.

use call::Call;
use sip_message::generators::OutOfDialogMethod;
use sip_message::generators::{generate_out_of_dialog_request, GenerateOutOfDialogRequestOpts};
use sip_message::header::{self, Uri, Via};
use sip_message::SipStr;

use super::*;
use crate::config::{B2buaConfig, Home};

const NORTH: u8 = 0;
const SOUTH: u8 = 1;

fn uri(text: &str) -> Uri {
    Uri::parse(&SipStr::owned(text)).expect("readable URI")
}

/// A node whose first home is north, at its own address, and whose second
/// is south.
fn config() -> B2buaConfig {
    let home = |name: &str, ip: &str| Home { name: name.into(), ip: ip.into(), port: 5060 };
    B2buaConfig {
        sip_local_ip: "192.0.2.10".into(),
        sip_local_port: 5060,
        homes: vec![home("north", "192.0.2.10"), home("south", "198.51.100.10")],
        ..Default::default()
    }
}

/// A call whose caller's leg `a`, under `alice-1555`, lives on the north
/// home and whose dialled leg `b-1`, under `1-alice-1555`, on the south one.
fn call() -> Call {
    let invite = generate_out_of_dialog_request(
        OutOfDialogMethod::Invite,
        &GenerateOutOfDialogRequestOpts {
            request_uri: Some(uri("sip:1555@198.51.100.1")),
            call_id: "alice-1555".into(),
            from: Some(
                header::From::from_uri(uri("sip:alice@192.0.2.1"))
                    .with_tag(SipStr::from_static("atag")),
            ),
            to: Some(header::To::from_uri(uri("sip:1555@198.51.100.1"))),
            cseq: 1,
            via: Some(Via::udp("192.0.2.1", 5060).with_branch(SipStr::from_static("z9hG4bKa"))),
            contact: Some(header::Contact::from_uri(uri("sip:alice@192.0.2.1:5060"))),
            max_forwards: Some(70),
            body: Vec::new(),
            content_type: None,
            extra_headers: vec![],
        },
    )
    .expect("the caller's INVITE");
    let mut call = crate::initial_invite::build_initial_call(
        &invite,
        "192.0.2.1:5060".parse().unwrap(),
        &B2buaConfig::default(),
        &mut sip_ids::TurnIds::fixed(1),
        0,
    );
    let mut b = call.a_leg.clone();
    b.leg_id = "b-1".into();
    b.call_id = "1-alice-1555".into();
    b.home = Some("south".into());
    call::helpers::add_b_leg(&mut call, b);
    call
}

/// Found by its Call-ID alone, a message is the home's of the leg holding
/// that Call-ID, and off any other home.
#[test]
fn a_message_found_by_its_call_id_belongs_to_the_home_of_the_leg_holding_it() {
    let (config, call) = (config(), call());
    assert!(!is_off_home(&config, &call, "alice-1555", None, NORTH));
    assert!(is_off_home(&config, &call, "alice-1555", None, SOUTH));
    assert!(!is_off_home(&config, &call, "1-alice-1555", None, SOUTH));
    assert!(is_off_home(&config, &call, "1-alice-1555", None, NORTH));
}

/// A mark naming a leg of another home than the arrival's is off home
/// whatever Call-ID the message bears, its own leg's or one no leg holds.
#[test]
fn a_mark_naming_a_leg_of_another_home_is_off_home_whatever_its_call_id() {
    let (config, call) = (config(), call());
    assert!(is_off_home(&config, &call, "1-alice-1555", Some("a"), SOUTH));
    assert!(is_off_home(&config, &call, "forged-1555", Some("a"), SOUTH));
    assert!(is_off_home(&config, &call, "alice-1555", Some("b-1"), NORTH));
    assert!(!is_off_home(&config, &call, "alice-1555", Some("a"), NORTH));
}

/// A Call-ID no leg holds, with no mark, names no leg: it is off every home.
/// With a mark it is the home's of the live leg the mark names.
#[test]
fn a_call_id_no_leg_holds_is_off_home_unless_a_mark_names_a_live_leg_of_it() {
    let (config, call) = (config(), call());
    assert!(is_off_home(&config, &call, "forged-1555", None, NORTH));
    assert!(is_off_home(&config, &call, "forged-1555", None, SOUTH));
    assert!(!is_off_home(&config, &call, "forged-1555", Some("b-1"), SOUTH));
}

/// A mark naming a leg the call does not hold is off every home, whatever
/// Call-ID the message bears.
#[test]
fn a_mark_naming_no_leg_of_the_call_is_off_every_home() {
    let (config, call) = (config(), call());
    assert!(is_off_home(&config, &call, "alice-1555", Some("zz"), NORTH));
    assert!(is_off_home(&config, &call, "1-alice-1555", Some("zz"), SOUTH));
    assert!(is_off_home(&config, &call, "forged-1555", Some("zz"), SOUTH));
}

/// A leg whose INVITE took a non-2xx final is no longer live: a message
/// naming it, by its mark or its Call-ID, is off its own home too, and a trip
/// under its Call-ID there finds no live holder.
#[test]
fn a_failed_leg_lives_on_no_home() {
    let config = config();
    let mut call = call();
    assert!(is_live(&call.b_legs[0]));
    *call.b_legs[0].invite_final_sent_mut() = Some(503);
    assert!(!is_live(&call.b_legs[0]));
    assert!(is_off_home(&config, &call, "1-alice-1555", None, SOUTH));
    assert!(is_off_home(&config, &call, "1-alice-1555", Some("b-1"), SOUTH));
    assert!(!live_holder_on_home(&config, &call, "1-alice-1555", SOUTH));
    assert!(!is_off_home(&config, &call, "alice-1555", Some("a"), NORTH));
}

/// A leg this stack is ending lives on its home while an answer is still
/// owed to it: its CANCEL in flight, until its INVITE's final.
#[test]
fn a_leg_being_cancelled_lives_on_its_home_until_its_final() {
    let config = config();
    let mut call = call();
    let mut dialled = call::OutboundInvite::new("btag", 0);
    dialled.cancel_sent = true;
    let record = call.b_legs[0].invite.as_mut().expect("bob's INVITE record");
    record.invite.as_mut().expect("its INVITE exchange").dialled = Some(dialled);
    assert_eq!(call.b_legs[0].state(), LegState::Terminated);
    assert!(is_live(&call.b_legs[0]));
    assert!(!is_off_home(&config, &call, "1-alice-1555", Some("b-1"), SOUTH));
    assert!(live_holder_on_home(&config, &call, "1-alice-1555", SOUTH));
    let invite = call.b_legs[0].outbound_invite_mut().expect("bob's dialled INVITE");
    invite.final_received = Some(487);
    assert!(!is_live(&call.b_legs[0]));
    assert!(is_off_home(&config, &call, "1-alice-1555", Some("b-1"), SOUTH));
}

/// A Call-ID two legs hold, one on each home, is either home's.
#[test]
fn a_call_id_held_on_both_homes_is_either_homes() {
    let config = config();
    let mut call = call();
    call.b_legs[0].call_id = "alice-1555".into();
    assert!(!is_off_home(&config, &call, "alice-1555", None, NORTH));
    assert!(!is_off_home(&config, &call, "alice-1555", None, SOUTH));
    assert!(live_holder_on_home(&config, &call, "alice-1555", SOUTH));
}
