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
            Home { name: "inner".into(), ip: "192.0.2.10".into(), port: 5060 },
            Home { name: "outer".into(), ip: "198.51.100.10".into(), port: 5080 },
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
