use super::*;

fn home(name: &str, ip: &str, port: u16) -> Home {
    Home { name: name.to_string(), ip: ip.to_string(), port }
}

fn two_homes() -> B2buaConfig {
    B2buaConfig {
        sip_local_ip: "192.0.2.10".to_string(),
        sip_local_port: 5060,
        homes: vec![home("inner", "192.0.2.10", 5060), home("outer", "198.51.100.10", 5080)],
        ..Default::default()
    }
}

#[test]
fn a_node_of_no_stated_home_serves_one_at_its_own_address() {
    let config = B2buaConfig::default();
    assert_eq!(config.home_count(), 1);
    assert_eq!(config.home_index(None), Some(0));
    assert_eq!(config.home_index(Some("outer")), None, "no home bears a name");
    assert_eq!(config.home_address(None), ("127.0.0.1", 5060));
    assert_eq!(config.home_name(0), None);
    assert!(config.validate_homes().is_ok());
}

#[test]
fn each_home_is_found_by_its_name_and_states_its_own_address() {
    let config = two_homes();
    assert_eq!(config.home_count(), 2);
    assert_eq!(config.home_index(Some("inner")), Some(0), "the first home's name");
    assert_eq!(config.home_index(Some("outer")), Some(1));
    assert_eq!(config.home_index(Some("elsewhere")), None);
    assert_eq!(config.home_address(Some("outer")), ("198.51.100.10", 5080));
    assert_eq!(config.home_address(None), ("192.0.2.10", 5060));
    assert_eq!(config.home_name(0), None, "a leg on the first home records none");
    assert_eq!(config.home_name(1), Some("outer"));
    assert_eq!(config.home_name(2), None);
    assert!(config.is_home_address("198.51.100.10", 5080));
    assert!(config.is_home_address("192.0.2.10", 5060));
    assert!(!config.is_home_address("198.51.100.10", 5060));
    assert!(config.validate().is_ok());
}

#[test]
fn the_first_home_is_the_nodes_own_address() {
    let mut config = two_homes();
    config.homes.swap(0, 1);
    let refused = config.validate().expect_err("the first home elsewhere");
    assert!(refused.contains("\"outer\" at 198.51.100.10:5080 is the first home"), "{refused}");
}

#[test]
fn two_homes_of_one_name_or_one_address_are_refused() {
    let mut config = two_homes();
    config.homes.push(home("outer", "203.0.113.10", 5060));
    config.homes.push(home("third", "198.51.100.10", 5080));
    let refused = config.validate_homes().expect_err("a name and an address twice");
    assert!(refused.contains("home name \"outer\" names two homes"), "{refused}");
    assert!(refused.contains("homes \"outer\" and \"third\" share the address"), "{refused}");
}

#[test]
fn home_addresses_are_compared_as_addresses() {
    let mut config = two_homes();
    config.sip_local_ip = "2001:db8::10".to_string();
    config.homes[0].ip = "[2001:db8:0::10]".to_string();
    config.homes.push(home("third", "2001:0db8::10", 5060));
    let refused = config.validate_homes().expect_err("one address written twice");
    assert!(!refused.contains("is the first home"), "the first home's address: {refused}");
    assert!(refused.contains("homes \"inner\" and \"third\" share the address"), "{refused}");
    assert_eq!(config.home_at("[2001:db8::10]", 5060), Some(0));
    assert_eq!(config.home_at("2001:db8:0:0::10", 5060), Some(0));
}

#[test]
fn a_home_is_named_and_states_an_ip_address_no_wildcard() {
    let mut config = two_homes();
    config.homes.push(home("", "203.0.113.10", 5060));
    config.homes.push(home("any", "0.0.0.0", 5060));
    config.homes.push(home("any6", "::", 5062));
    config.homes.push(home("named", "sbc.example.invalid", 5060));
    let refused = config.validate_homes().expect_err("four findings");
    assert!(refused.contains("the home at 203.0.113.10:5060 has an empty name"), "{refused}");
    assert!(refused.contains("home \"any\" at 0.0.0.0 is a wildcard"), "{refused}");
    assert!(refused.contains("home \"any6\" at :: is a wildcard"), "{refused}");
    assert!(
        refused.contains("home \"named\" at \"sbc.example.invalid\" states no IP"),
        "{refused}"
    );
}

#[test]
fn homes_beyond_the_first_serve_a_node_alone() {
    let mut config = two_homes();
    config.front = Front::single_face("192.0.2.1", 5060);
    let refused = config.validate().expect_err("homes behind the proxy");
    assert!(refused.contains("behind the front proxy"), "{refused}");
    config.homes.truncate(1);
    assert!(config.validate_homes().is_ok(), "one home behind the proxy is today's node");
}
