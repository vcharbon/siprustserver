use sip_message::Transport;

use super::*;

fn address(text: &str) -> HomeAddress {
    text.parse().unwrap_or_else(|refused| panic!("{text}: {refused}"))
}

fn home(name: &str, ip: &str, port: u16) -> Home {
    let transport = Transport::Udp;
    Home {
        name: name.to_string(),
        ip: address(ip),
        port,
        transport,
        contact_host: None,
        contact_port: None,
        realm: None,
    }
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
    assert!(config.home_at("198.51.100.10", 5080, Transport::Udp).is_some());
    assert!(config.home_at("192.0.2.10", 5060, Transport::Udp).is_some());
    assert!(!config.home_at("198.51.100.10", 5060, Transport::Udp).is_some());
    assert!(config.validate().is_ok());
}

#[test]
fn the_first_home_is_the_nodes_own_address() {
    let mut config = two_homes();
    config.homes.swap(0, 1);
    let refused = config.validate().expect_err("the first home elsewhere");
    assert!(refused.contains("\"outer\" at 198.51.100.10:5080 is the first home"), "{refused}");
}

/// The first home named states the node's own address as the node writes
/// it, whatever spelling the home was read from: a node of one home's bytes.
#[test]
fn the_first_home_by_its_name_states_the_nodes_own_address() {
    let mut config = two_homes();
    config.sip_local_ip = "2001:0db8::10".to_string();
    config.homes[0] = home("inner", "[2001:db8:0::10]", 5060);
    assert!(config.validate_homes().is_ok(), "one address in two spellings");
    assert_eq!(config.home_address(Some("inner")), ("2001:0db8::10", 5060));
    assert_eq!(config.home_address(None), ("2001:0db8::10", 5060));
}

#[test]
fn a_home_address_is_read_once_to_its_canonical_text() {
    for (text, canonical) in [
        ("198.51.100.10", "198.51.100.10"),
        ("::ffff:198.51.100.10", "198.51.100.10"),
        ("[::ffff:198.51.100.10]", "198.51.100.10"),
        ("2001:0db8:0::10", "2001:db8::10"),
        ("[2001:db8::10]", "2001:db8::10"),
    ] {
        let read = address(text);
        assert_eq!(read.as_str(), canonical, "{text}");
        assert_eq!(read.ip(), canonical.parse::<IpAddr>().expect("canonical"), "{text}");
    }
    let mut config = two_homes();
    config.homes[1] = home("outer", "::ffff:198.51.100.10", 5080);
    assert_eq!(config.home_address(Some("outer")), ("198.51.100.10", 5080), "one spelling stated");
}

#[test]
fn a_name_unbalanced_brackets_or_a_bracketed_ipv4_address_is_no_home_address() {
    for (text, why) in [
        ("sbc.example.invalid", "states no IP address"),
        ("[2001:db8::10", "unbalanced brackets"),
        ("2001:db8::10]", "unbalanced brackets"),
        ("[]", "states no IP address"),
        ("[192.0.2.10]", "brackets an IPv4 address"),
    ] {
        let refused = text.parse::<HomeAddress>().expect_err(text);
        assert!(refused.contains(why), "{text}: {refused}");
    }
}

#[test]
fn a_wildcard_multicast_or_broadcast_address_in_any_spelling_is_no_home_address() {
    for (text, why) in [
        ("0.0.0.0", "a wildcard"),
        ("::", "a wildcard"),
        ("[::]", "a wildcard"),
        ("::ffff:0.0.0.0", "a wildcard"),
        ("224.0.0.1", "a group address"),
        ("ff02::1", "a group address"),
        ("::ffff:239.1.2.3", "a group address"),
        ("255.255.255.255", "a group address"),
        ("::ffff:255.255.255.255", "a group address"),
    ] {
        let refused = text.parse::<HomeAddress>().expect_err(text);
        assert!(refused.contains(why), "{text}: {refused}");
    }
}

#[test]
fn two_homes_of_one_name_or_one_address_in_any_spelling_are_refused() {
    let mut config = two_homes();
    config.homes.push(home("outer", "203.0.113.10", 5060));
    config.homes.push(home("third", "::ffff:198.51.100.10", 5080));
    let refused = config.validate_homes().expect_err("a name and an address twice");
    assert!(refused.contains("home name \"outer\" names two homes"), "{refused}");
    assert!(refused.contains("homes \"outer\" and \"third\" share the address"), "{refused}");
}

#[test]
fn home_addresses_are_compared_as_addresses() {
    let mut config = two_homes();
    config.sip_local_ip = "2001:db8::10".to_string();
    config.homes[0] = home("inner", "[2001:db8:0::10]", 5060);
    config.homes.push(home("third", "2001:0db8::10", 5060));
    let refused = config.validate_homes().expect_err("one address written twice");
    assert!(!refused.contains("is the first home"), "the first home's address: {refused}");
    assert!(refused.contains("homes \"inner\" and \"third\" share the address"), "{refused}");
    assert_eq!(config.home_at("[2001:db8::10]", 5060, Transport::Udp), Some(0));
    assert_eq!(config.home_at("2001:db8:0:0::10", 5060, Transport::Udp), Some(0));
}

/// A host read off a message that is a home's address in another spelling,
/// IPv4-mapped included, is that home's; the node's own address so written
/// is the first home's.
#[test]
fn a_host_naming_a_home_in_another_spelling_is_that_homes() {
    let config = two_homes();
    assert_eq!(config.home_at("::ffff:198.51.100.10", 5080, Transport::Udp), Some(1));
    assert_eq!(config.home_at("[::ffff:198.51.100.10]", 5080, Transport::Udp), Some(1));
    assert_eq!(config.home_at("::ffff:192.0.2.10", 5060, Transport::Udp), Some(0));
    assert_eq!(config.home_at("::ffff:198.51.100.11", 5080, Transport::Udp), None);
}

#[test]
fn a_home_is_named_and_has_a_port() {
    let mut config = two_homes();
    config.homes.push(home("", "203.0.113.10", 5060));
    config.homes.push(home("portless", "203.0.113.11", 0));
    let refused = config.validate_homes().expect_err("two findings");
    assert!(refused.contains("the home at 203.0.113.10:5060 has an empty name"), "{refused}");
    assert!(refused.contains("home \"portless\" at 203.0.113.11 states port 0"), "{refused}");
}

/// A worker behind the proxy whose homes beyond the first stand for the outside addresses
/// `outsides` of it, over TLS, all at the worker's own address.
fn behind_the_proxy(outsides: &[(&str, u16)]) -> B2buaConfig {
    let mut config = two_homes();
    config.front = Front::single_face("192.0.2.1", 5060);
    config.homes.truncate(1);
    for (place, (host, port)) in outsides.iter().enumerate() {
        config.homes.push(Home {
            transport: Transport::Tls,
            contact_host: Some(host.parse().expect("a host")),
            contact_port: Some(*port),
            ..home(&format!("outside-{place}"), "192.0.2.10", 5060)
        });
    }
    config
}

#[test]
fn a_home_behind_the_proxy_stands_for_one_of_its_outside_addresses() {
    let config = behind_the_proxy(&[("sip1.example.com", 5061), ("sip2.example.com", 5061)]);
    assert_eq!(config.validate(), Ok(()));
    assert_eq!(config.home_contact(None), ("192.0.2.1", 5060), "the first home's");
    assert_eq!(config.home_contact(Some("outside-0")), ("sip1.example.com", 5061));
    assert_eq!(config.home_contact(Some("outside-1")), ("sip2.example.com", 5061));
    assert_eq!(config.home_address(Some("outside-1")), ("192.0.2.10", 5060));
}

/// Its peers use TLS and its Via says TCP, what carries the proxy's link: each reader
/// of a transport reads the one it is about.
#[test]
fn a_home_behind_the_proxy_states_what_carries_its_link_in_its_vias_alone() {
    let config = behind_the_proxy(&[("sip1.example.com", 5061), ("sip2.example.com", 5061)]);
    let second = Some("outside-1");
    assert_eq!(config.home_transport(second), Transport::Tls);
    assert_eq!(config.home_carrier(second), Transport::Tcp);
    assert_eq!(config.home_carrier(None), Transport::Udp, "the first home's own");
    let (linked, secured) = (Via::tcp("192.0.2.10", 5060), Via::tls("192.0.2.10", 5060));
    assert!(config.is_home_stated_by(second, &linked));
    assert!(!config.is_home_stated_by(second, &secured));
    assert_eq!(config.home_stated_by(&linked), Some(1), "the first of those it states");
    assert_eq!(config.home_stated_by(&secured), None);
    assert!(config.may_dial(true, second));
    assert!(!config.may_dial(true, None));
    assert_eq!(config.home_over(Transport::Tls, None), Some(1));

    let alone = B2buaConfig { front: Front::Standalone, ..config };
    assert_eq!(alone.home_carrier(second), Transport::Tls);
}

/// A worker whose one home is over TLS has its connections with the proxy itself.
#[test]
fn the_first_home_behind_the_proxy_is_carried_by_its_own_transport() {
    let mut config = behind_the_proxy(&[]);
    config.sip_transport = Transport::Tls;
    config.homes[0].transport = Transport::Tls;
    assert_eq!(config.home_carrier(None), Transport::Tls);
    assert_eq!(config.home_carrier(Some("inner")), Transport::Tls);
}

#[test]
fn a_home_behind_the_proxy_that_stands_for_no_address_of_its_own_is_refused() {
    let refused = |config: B2buaConfig| config.validate_homes().expect_err("a finding");
    let twins = behind_the_proxy(&[("sip1.example.com", 5061), ("sip1.example.com", 5061)]);
    let twins = refused(twins);
    assert!(twins.contains("stand for one outside address"), "{twins}");

    let mut config = behind_the_proxy(&[("sip1.example.com", 5061)]);
    config.homes[1].contact_port = None;
    let nowhere = refused(config);
    assert!(nowhere.contains("states no outside address"), "{nowhere}");

    let mut config = behind_the_proxy(&[("sip1.example.com", 5061)]);
    config.homes[1].transport = Transport::Udp;
    let datagrams = refused(config);
    assert!(datagrams.contains("datagrams come to the first"), "{datagrams}");

    let mut config = behind_the_proxy(&[]);
    config.homes[0].contact_port = Some(5070);
    let first = refused(config);
    assert!(first.contains("the first home states an address"), "{first}");
}

#[test]
fn homes_of_one_address_are_told_apart_by_their_transport() {
    let over = |name: &str, transport| Home { transport, ..home(name, "192.0.2.10", 5060) };
    let mut config = two_homes();
    config.homes = vec![over("udp", Transport::Udp), over("tcp", Transport::Tcp)];
    assert_eq!(config.validate_homes(), Ok(()));
    let place = |via: Via| config.home_stated_by(&via);
    assert_eq!(place(Via::udp("192.0.2.10", 5060)), Some(0));
    assert_eq!(place(Via::tcp("192.0.2.10", 5060)), Some(1));
    assert_eq!(place(Via::tls("192.0.2.10", 5060)), None);
    assert_eq!(config.home_over(Transport::Tcp, None), Some(1));
    assert_eq!(config.home_over(Transport::Tls, Some("tcp")), None);

    config.homes.push(over("again", Transport::Tcp));
    let refused = config.validate_homes().unwrap_err();
    assert!(refused.contains("192.0.2.10:5060 over TCP"), "{refused}");
    config.homes = vec![over("tcp", Transport::Tcp)];
    let refused = config.validate_homes().unwrap_err();
    assert!(refused.contains("the node's own transport UDP"), "{refused}");
}

#[test]
fn the_host_of_a_contact_is_a_name_or_an_address_one_node_is_reached_at() {
    let read = |text: &str| text.parse::<ContactHost>().map(|host| host.as_str().to_string());
    assert_eq!(read("sbc1.example.com").as_deref(), Ok("sbc1.example.com"));
    assert_eq!(read("203.0.113.5").as_deref(), Ok("203.0.113.5"));
    assert_eq!(read("[2001:db8::5]").as_deref(), Ok("2001:db8::5"));
    for refused in ["", "a b", "sbc1.example.com:5061", "2001:db8::5", "0.0.0.0", "a;x=y", "a>"] {
        assert!(read(refused).is_err(), "{refused:?}");
    }
}

/// The homes of a realm take a leg's messages one for another, so all carry one transport.
#[test]
fn a_realm_is_of_homes_over_one_transport() {
    let mut config = behind_the_proxy(&[("sip1.example.com", 5061), ("sip2.example.com", 5061)]);
    config.homes[1].realm = Some("outside".into());
    assert!(!config.is_of_the_realm(Some("outside-0"), 2), "the second is of none");
    config.homes[2].realm = Some("outside".into());
    assert_eq!(config.validate(), Ok(()));
    for (of, home, expected) in [
        (Some("outside-0"), 1, true),
        (Some("outside-0"), 2, true),
        (Some("outside-0"), 0, false),
        (None, 0, true),
        (None, 1, false),
        (Some("unknown"), 1, false),
    ] {
        assert_eq!(config.is_of_the_realm(of, home), expected, "{of:?} at {home}");
    }
    config.homes[2].transport = Transport::Tcp;
    let refused = config.validate_homes().expect_err("two transports");
    let said = "homes \"outside-0\" and \"outside-1\" are of one realm over TLS and TCP";
    assert!(refused.contains(said), "{refused}");
}
