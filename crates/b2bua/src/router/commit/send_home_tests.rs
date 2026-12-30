//! The home an emission leaves from: its top Via's when a home of the node
//! has that address, else its leg's; none when its leg lives on a home the
//! configuration does not state or, on a node of several homes, when the
//! call holds no leg it names.

use b2bua_core::effects::{OutboundBody, OutboundSipEffect, OutboundTxnMode};
use b2bua_sdk::rewrite::Provenance;
use call::Call;
use sip_message::parser::custom::CustomParser;
use sip_message::{SipMessage, SipParser};
use sip_txn::HomeId;

use super::{home_of, hop_of};
use crate::config::{B2buaConfig, Home};
use crate::initial_invite::build_initial_call;
use crate::router::cannot_leave::CannotLeave;

/// A node whose first home is north, at its own address, and whose second
/// is south.
fn two_homes() -> B2buaConfig {
    let home = |name: &str, ip: &str| Home {
        transport: sip_message::Transport::Udp,
        name: name.into(),
        ip: ip.parse().expect("an address"),
        port: 5060,
        contact_host: None,
        contact_port: None,
        realm: None,
    };
    B2buaConfig {
        sip_local_ip: "192.0.2.10".into(),
        sip_local_port: 5060,
        homes: vec![home("north", "192.0.2.10"), home("south", "198.51.100.10")],
        ..Default::default()
    }
}

/// A call whose dialled leg `b-1` lives on the home `home` names.
fn call_with_leg_on(home: Option<&str>) -> Call {
    let invite = crate::test_call::invite("w0", "", "send-home");
    let config = B2buaConfig::default();
    let mut call = build_initial_call(
        &invite,
        crate::test_call::src(),
        &config,
        &mut sip_ids::TurnIds::fixed(1),
        0,
    );
    let mut leg = call::testkit::dialled_leg("b-1", "w0-tag");
    leg.home = home.map(str::to_string);
    call::helpers::add_b_leg(&mut call, leg);
    call
}

/// A BYE whose top Via names `via`, emitted for `leg`.
fn bye(via: &str, leg: Option<&str>) -> OutboundSipEffect {
    let raw = format!(
        "BYE sip:carol@203.0.113.3:5070 SIP/2.0\r\nVia: SIP/2.0/UDP {via};branch=z9hG4bK-sh\r\n\
         Max-Forwards: 70\r\nFrom: <sip:svc@192.0.2.10>;tag=w0-tag\r\n\
         To: <sip:carol@203.0.113.3>;tag=carol\r\nCall-ID: b-1-call-id\r\nCSeq: 2 BYE\r\n\
         Content-Length: 0\r\n\r\n"
    );
    let Ok(SipMessage::Request(request)) = CustomParser::new().parse(raw.as_bytes()) else {
        unreachable!("a fixed BYE parses")
    };
    OutboundSipEffect {
        body: OutboundBody::Request(request),
        mode: OutboundTxnMode::NewClient(call::TxnKind::NonInvite),
        destination: ("203.0.113.3".into(), 5070),
        label: "BYE".into(),
        leg_id: leg.map(str::to_string),
        provenance: Provenance::Authored,
        from_leg: None,
    }
}

#[test]
fn a_request_leaves_from_the_home_its_top_via_names_else_its_legs() {
    let config = two_homes();
    let call = call_with_leg_on(Some("south"));
    assert_eq!(home_of(&config, &call, &bye("192.0.2.10:5060", Some("b-1"))), Some(HomeId::FIRST));
    assert_eq!(
        home_of(&config, &call, &bye("203.0.113.9:5060", Some("b-1"))),
        Some(HomeId::new(1))
    );
}

/// Homes that share the worker's address, as those behind the front proxy do: the Via
/// states no one of them, the leg does.
#[test]
fn a_request_whose_via_names_several_homes_leaves_from_its_legs() {
    let mut config = two_homes();
    for name in ["third", "fourth"] {
        config.homes.push(Home { name: name.into(), ..config.homes[1].clone() });
    }
    for (name, place) in [("south", 1), ("third", 2), ("fourth", 3)] {
        let call = call_with_leg_on(Some(name));
        let bye = bye("198.51.100.10:5060", Some("b-1"));
        assert_eq!(home_of(&config, &call, &bye), Some(HomeId::new(place)), "{name}");
    }
}

#[test]
fn a_leg_on_a_home_the_configuration_does_not_state_leaves_from_none() {
    let config = two_homes();
    let call = call_with_leg_on(Some("elsewhere"));
    assert_eq!(home_of(&config, &call, &bye("203.0.113.9:5060", Some("b-1"))), None);
}

#[test]
fn an_emission_naming_no_leg_leaves_from_the_first_home_of_one_and_from_none_of_several() {
    let call = call_with_leg_on(None);
    let unnamed = bye("203.0.113.9:5060", None);
    assert_eq!(home_of(&two_homes(), &call, &unnamed), None);
    assert_eq!(home_of(&B2buaConfig::default(), &call, &unnamed), Some(HomeId::FIRST));
}

/// A leg that names its peer leaves to it: at the address stated, else where its
/// first message went, else where the peer is connected from, else not at all.
#[test]
fn an_emission_for_a_peer_is_led_to_it_wherever_it_is_known_to_be() {
    let mut call = call_with_leg_on(None);
    let mut named = bye("192.0.2.10:5060", Some("b-1"));
    let connected = "198.51.100.7:49152".parse().ok();
    let led = |call: &Call, eff: &OutboundSipEffect, connected| {
        let hop = hop_of(call, eff, |_| connected)?;
        Ok::<_, CannotLeave>((hop.address.to_string(), hop.peer.map(|peer| peer.name.to_string())))
    };
    let to = |address: &str, peer: Option<&str>| (address.to_string(), peer.map(str::to_string));
    call.b_legs[0].source = call::RemoteInfo { address: "192.0.2.7".into(), port: 5061 };
    assert_eq!(led(&call, &named, connected).unwrap(), to("203.0.113.3:5070", None));
    call.b_legs[0].peer = Some(Box::new(call::LegPeer::named("box7")));
    let his = Some("box7");
    assert_eq!(led(&call, &named, connected).unwrap(), to("203.0.113.3:5070", his));
    named.destination = ("callee.example.com".into(), 5061);
    assert_eq!(led(&call, &named, connected).unwrap(), to("192.0.2.7:5061", his));
    call.b_legs[0].source.address = "callee.example.com".into();
    assert_eq!(led(&call, &named, connected).unwrap(), to("198.51.100.7:49152", his));
    assert!(matches!(led(&call, &named, None), Err(CannotLeave::NotConnected)));
    call.b_legs[0].peer = None;
    assert!(matches!(led(&call, &named, connected), Err(CannotLeave::Unaddressable)));
}
