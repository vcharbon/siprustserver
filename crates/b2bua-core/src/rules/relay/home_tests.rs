//! The home a leg lives on (ADR-0077): the caller's leg on its INVITE's
//! arrival home, a dialled leg on the home its route names, else the
//! caller's, and no leg on a home the node does not serve.

use b2bua_sdk::config::Home;
use call::Call;

use super::home::{dialled_home, UnknownHome};
use crate::config::B2buaConfig;
use crate::initial_invite::build_initial_call_on;
use crate::test_call::{invite, src};

fn two_homes() -> B2buaConfig {
    B2buaConfig {
        sip_local_ip: "192.0.2.10".into(),
        sip_local_port: 5060,
        homes: vec![
            Home {
                name: "inner".into(),
                ip: "192.0.2.10".parse().expect("an address"),
                port: 5060,
            },
            Home {
                name: "outer".into(),
                ip: "198.51.100.10".parse().expect("an address"),
                port: 5080,
            },
        ],
        ..B2buaConfig::default()
    }
}

fn arrived_on(config: &B2buaConfig, home: u8) -> Call {
    let mut ids = sip_ids::TurnIds::fixed(1);
    build_initial_call_on(&invite("homes"), src(), (config, home), &mut ids, 0)
}

#[test]
fn the_callers_leg_lives_on_its_arrival_home_and_its_contact_names_it() {
    let config = two_homes();
    let outer = arrived_on(&config, 1);
    assert_eq!(outer.a_leg.home.as_deref(), Some("outer"));
    assert!(outer.a_leg.contact.contains("@198.51.100.10:5080"), "{}", outer.a_leg.contact);
    let inner = arrived_on(&config, 0);
    assert_eq!(inner.a_leg.home, None, "the first home is stated as none");
    assert!(inner.a_leg.contact.contains("@192.0.2.10:5060"), "{}", inner.a_leg.contact);
}

#[test]
fn a_dialled_leg_lives_on_the_home_its_route_names_else_the_callers() {
    let config = two_homes();
    let call = arrived_on(&config, 1);
    assert_eq!(dialled_home(&config, &call, None), Ok(Some("outer".into())));
    assert_eq!(dialled_home(&config, &call, Some("inner")), Ok(None));
    assert_eq!(
        dialled_home(&config, &arrived_on(&config, 0), Some("outer")),
        Ok(Some("outer".into()))
    );
}

/// The INVITE dialling `leg_id` on the outer home, the charging vector
/// armed, from a caller's INVITE that carries none.
fn dialled_on_outer(leg_id: &str) -> sip_message::SipRequest {
    let config = two_homes();
    let marks = super::CallMarks {
        call_ref: "w0|call-ref|xyz",
        incarnation_mark: "k",
        is_emergency: false,
        owners: crate::owners::Owners::none(),
    };
    let (_leg, effect) = super::build_b_leg_on(
        marks,
        leg_id,
        &super::advert::advertisement_tests::a_leg_invite_carrying(&[]),
        ("198.51.100.1".to_string(), 5060),
        None,
        None,
        None,
        (&config, Some("outer")),
        &mut sip_ids::TurnIds::fixed(0xCAB),
        None,
        &[],
        &sip_message::generators::CapabilitySet::default(),
        Some(&call::features::ChargingVectorFeature::default()),
        &[],
        &[],
        None,
        true,
        0,
        &mut Vec::new(),
    )
    .expect("no identity rewrites, so nothing to refuse");
    match effect.body {
        crate::effects::OutboundBody::Request(invite) => invite,
        _ => panic!("a dialled leg's effect carries its INVITE"),
    }
}

/// A leg whose id carries no number takes a Call-ID minted by this node,
/// its host the address of the home the leg lives on.
#[test]
fn a_call_id_minted_for_a_leg_names_its_home() {
    let invite = dialled_on_outer("transfer");
    let call_id = invite.call_id().as_str();
    assert!(call_id.ends_with("@198.51.100.10"), "the minted Call-ID's host: {call_id}");
}

/// The charging vector a dialled leg generates names the address of the home
/// the leg lives on as the element that generated it (RFC 7315 §5.6).
#[test]
fn a_charging_vector_minted_for_a_leg_is_generated_at_its_home() {
    use sip_message::header::{ChargingVector, HeaderValue};
    let invite = dialled_on_outer("b-1");
    let name = ChargingVector::header_name();
    let line = invite.headers().iter().find(|h| name.matches(&h.name)).expect("a vector");
    let vector = ChargingVector::parse(&line.value).expect("RFC 7315 §5.6 form");
    assert_eq!(vector.icid_generated_at(), Some("198.51.100.10"));
}

#[test]
fn a_route_naming_no_home_of_the_node_is_refused() {
    let config = two_homes();
    let call = arrived_on(&config, 0);
    assert_eq!(
        dialled_home(&config, &call, Some("elsewhere")),
        Err(UnknownHome("elsewhere".into()))
    );
    let one_home = B2buaConfig::default();
    assert_eq!(dialled_home(&one_home, &call, Some("inner")), Err(UnknownHome("inner".into())));
    assert_eq!(dialled_home(&one_home, &call, None), Ok(None));
}
