//! The home a leg lives on (ADR-0080): the caller's leg on its INVITE's
//! arrival home, a dialled leg on the home its route names, else the
//! caller's, and no leg on a home the node does not serve.

use b2bua_sdk::config::Home;
use call::Call;
use sip_message::Transport;

use super::home::{dialled_home, named_home, StatedHome, UnknownHome};
use crate::config::B2buaConfig;
use crate::initial_invite::build_initial_call_on;
use crate::test_call::{invite, src};

fn two_homes() -> B2buaConfig {
    B2buaConfig {
        sip_local_ip: "192.0.2.10".into(),
        sip_local_port: 5060,
        homes: vec![
            Home {
                transport: Transport::Udp,
                name: "inner".into(),
                ip: "192.0.2.10".parse().expect("an address"),
                port: 5060,
                contact_host: None,
                contact_port: None,
                realm: None,
            },
            Home {
                transport: Transport::Udp,
                name: "outer".into(),
                ip: "198.51.100.10".parse().expect("an address"),
                port: 5080,
                contact_host: None,
                contact_port: None,
                realm: None,
            },
        ],
        ..B2buaConfig::default()
    }
}

fn arrived_on(config: &B2buaConfig, home: u8) -> Call {
    let mut ids = sip_ids::TurnIds::fixed(1);
    build_initial_call_on(&invite("homes"), src(), (config, home), &mut ids, 0)
}

fn by_name(name: &str) -> StatedHome<'_> {
    StatedHome { name: Some(name), ..StatedHome::default() }
}

fn over(transport: &str) -> StatedHome<'_> {
    StatedHome { transport: Some(transport), ..StatedHome::default() }
}

/// A node at one address over UDP, TCP and TLS, and at another over TCP alone.
fn homes_by_transport() -> B2buaConfig {
    let home = |name: &str, ip: &str, port, transport| Home {
        name: name.into(),
        ip: ip.parse().expect("an address"),
        port,
        transport,
        contact_host: None,
        contact_port: None,
        realm: None,
    };
    B2buaConfig {
        sip_local_ip: "192.0.2.10".into(),
        sip_local_port: 5060,
        homes: vec![
            home("udp", "192.0.2.10", 5060, Transport::Udp),
            home("tcp", "192.0.2.10", 5060, Transport::Tcp),
            home("tls", "192.0.2.10", 5061, Transport::Tls),
            home("far", "198.51.100.10", 5060, Transport::Tcp),
        ],
        ..B2buaConfig::default()
    }
}

#[test]
fn a_leg_is_dialled_over_the_transport_its_route_states_at_the_callers_address() {
    let config = homes_by_transport();
    config.validate_homes().expect("homes telling apart by transport");
    let on_tls = arrived_on(&config, 2);
    assert!(
        on_tls.a_leg.contact.contains("@192.0.2.10:5061;transport=tls"),
        "{}",
        on_tls.a_leg.contact
    );
    let dialled = |stated| dialled_home(&config, &on_tls, stated);
    assert_eq!(dialled(over("tcp")), Ok(Some("tcp".into())));
    assert_eq!(dialled(over("TLS")), Ok(Some("tls".into())));
    assert_eq!(dialled(over("udp")), Ok(None), "the first home is stated as none");
    assert_eq!(dialled(StatedHome::default()), Ok(None), "an unstated transport is UDP");
    let named = |name| StatedHome { name: Some(name), ..over("tcp") };
    assert_eq!(dialled(named("far")), Ok(Some("far".into())));
    assert!(dialled(named("tls")).is_err(), "a home over another transport than the one stated");
}

/// Where the node would dial whoever answers in the place of the peer a route names,
/// the route is refused.
#[test]
fn a_leg_for_a_named_peer_is_dialled_where_peers_are_known_or_not_at_all() {
    let config = homes_by_transport();
    let call = arrived_on(&config, 0);
    let to_peer = StatedHome { peer: Some("Carrier"), ..StatedHome::default() };
    assert_eq!(dialled_home(&config, &call, to_peer), Ok(Some("tls".into())), "TLS, unstated");
    assert_eq!(to_peer.leg_peer(), Some(call::LegPeer::named("carrier")), "in small letters");
    for elsewhere in ["udp", "tcp"] {
        let over = StatedHome { transport: Some(elsewhere), ..to_peer };
        assert!(dialled_home(&config, &call, over).is_err(), "over {elsewhere}");
        let named = StatedHome { name: Some(elsewhere), ..to_peer };
        assert!(dialled_home(&config, &call, named).is_err(), "on the home {elsewhere}");
    }
    let one = B2buaConfig { sip_transport: Transport::Tls, ..B2buaConfig::default() };
    let call = arrived_on(&one, 0);
    assert_eq!(dialled_home(&one, &call, to_peer), Ok(None));
    let front = crate::config::Front::single_face("192.0.2.20", 5060);
    let proxied = B2buaConfig { front, ..one };
    assert!(dialled_home(&proxied, &call, to_peer).is_err(), "every leg is with the proxy");
}

/// A worker behind the front proxy, whose second home stands for an outside address over
/// TLS and whose third for one over TCP.
fn behind_the_proxy() -> B2buaConfig {
    let mut config = homes_by_transport();
    config.front = crate::config::Front::single_face("192.0.2.1", 5060);
    let outside = |name: &str, transport, port| Home {
        contact_host: Some("sip1.example.com".parse().expect("a host")),
        contact_port: Some(port),
        name: name.into(),
        transport,
        ..config.homes[0].clone()
    };
    let further = [outside("tls", Transport::Tls, 5061), outside("tcp", Transport::Tcp, 5060)];
    config.homes.truncate(1);
    config.homes.extend(further);
    config.validate_homes().expect("homes behind the proxy");
    config
}

/// The proxy names the peer of each message it hands over its link, so a leg there is
/// with that peer. The leg's Contact is for the peer, its Via for the link.
#[test]
fn a_leg_behind_the_proxy_is_dialled_to_a_named_peer_on_a_home_over_tls_alone() {
    let config = behind_the_proxy();
    let call = arrived_on(&config, 1);
    let contact = &call.a_leg.contact;
    assert!(contact.contains("@sip1.example.com:5061;transport=tls"), "{contact}");
    let via = crate::stack_identity::LocalAddress::of(&config, Some("tls"));
    assert_eq!((via.ip, via.port, via.transport), ("192.0.2.10", 5060, Transport::Tcp));

    let to_peer = StatedHome { peer: Some("carrier"), ..StatedHome::default() };
    assert_eq!(dialled_home(&config, &call, to_peer), Ok(Some("tls".into())));
    assert!(dialled_home(&config, &call, over("tls")).is_err(), "whom it is with is not told");
    assert_eq!(dialled_home(&config, &call, over("tcp")), Ok(Some("tcp".into())));
    for elsewhere in ["udp", "tcp"] {
        let over = StatedHome { transport: Some(elsewhere), ..to_peer };
        assert!(dialled_home(&config, &call, over).is_err(), "over {elsewhere}");
    }
    let mut first = config.clone();
    first.sip_transport = Transport::Tls;
    first.homes[0].transport = Transport::Tls;
    let on_first = StatedHome { name: Some("udp"), ..to_peer };
    assert!(dialled_home(&first, &call, on_first).is_err(), "its connections are the proxy's");
}

#[test]
fn a_transport_the_node_does_not_serve_at_the_address_is_refused() {
    let config = homes_by_transport();
    let far = arrived_on(&config, 3);
    assert!(dialled_home(&config, &far, over("tls")).is_err());
    assert!(dialled_home(&config, &far, over("sctp")).is_err());
    let unstated = dialled_home(&config, &far, StatedHome::default());
    assert_eq!(unstated, Ok(Some("far".into())), "no UDP there: the caller's own");
    let udp_only = B2buaConfig::default();
    assert!(dialled_home(&udp_only, &arrived_on(&udp_only, 0), over("tcp")).is_err());
}

#[test]
fn a_named_home_tells_the_first_by_its_name_and_none_on_an_unnamed_node() {
    let config = homes_by_transport();
    assert_eq!(named_home(&config, over("udp"), Some("tls")), Ok(Some("udp".into())));
    let only_tcp = B2buaConfig { sip_transport: Transport::Tcp, ..B2buaConfig::default() };
    assert_eq!(named_home(&only_tcp, over("tcp"), None), Ok(None));
    assert!(named_home(&only_tcp, over("udp"), None).is_err());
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
    assert_eq!(dialled_home(&config, &call, StatedHome::default()), Ok(Some("outer".into())));
    assert_eq!(dialled_home(&config, &call, by_name("inner")), Ok(None));
    assert_eq!(
        dialled_home(&config, &arrived_on(&config, 0), by_name("outer")),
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
        dialled_home(&config, &call, by_name("elsewhere")),
        Err(UnknownHome("elsewhere".into()))
    );
    let one_home = B2buaConfig::default();
    assert_eq!(dialled_home(&one_home, &call, by_name("inner")), Err(UnknownHome("inner".into())));
    assert_eq!(dialled_home(&one_home, &call, StatedHome::default()), Ok(None));
}

/// A caller who asks for a secure path is refused rather than dialled in clear
/// (RFC 3261 §26.2.2), whether the route or the INVITE states the URI. A node
/// that serves no TLS dials it as any other.
#[test]
fn a_sips_uri_leaves_a_node_with_tls_over_tls_alone() {
    let dialled = |config: &B2buaConfig, home: Option<&str>, uri: &str| {
        let call = arrived_on(config, 0);
        super::build_b_leg_on(
            super::CallMarks::of(&call, crate::owners::Owners::none()),
            "b-1",
            &invite("homes"),
            ("203.0.113.5".into(), 5061),
            Some(uri),
            None,
            None,
            (config, home),
            &mut sip_ids::TurnIds::fixed(2),
            None,
            &[],
            &Default::default(),
            None,
            &[],
            &[],
            None,
            true,
            0,
            &mut Vec::new(),
        )
        .map(|_| ())
        .map_err(|refused| refused.field)
    };
    let (with_tls, without) = (homes_by_transport(), two_homes());
    let tls = with_tls.homes.iter().find(|home| home.transport == Transport::Tls);
    let tls = tls.map(|home| home.name.as_str());
    let (secure, plain) = ("sips:bob@example.com", "sip:bob@example.com");
    assert_eq!(dialled(&with_tls, tls, secure), Ok(()));
    assert_eq!(dialled(&with_tls, None, secure), Err("transport"));
    assert_eq!(dialled(&with_tls, None, plain), Ok(()));
    assert_eq!(dialled(&without, None, secure), Ok(()));
}
