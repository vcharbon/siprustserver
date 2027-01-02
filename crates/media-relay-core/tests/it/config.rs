//! An invalid range or inactivity time is refused when the configuration is
//! built; the relay's own IPs are the one its ports are on and those added,
//! in any spelling.

use std::net::IpAddr;
use std::time::Duration;

use media_relay_core::{ConfigError, InterfaceId, RelayConfig};

use crate::support::RELAY_IP;

const T: Duration = Duration::from_secs(30);

#[test]
fn a_range_on_an_odd_port_is_refused() {
    assert_eq!(RelayConfig::new(RELAY_IP, 30001, 4, T), Err(ConfigError::OddFirstPort(30001)));
}

#[test]
fn a_range_on_port_zero_is_refused() {
    assert_eq!(RelayConfig::new(RELAY_IP, 0, 4, T), Err(ConfigError::ZeroFirstPort));
}

#[test]
fn an_empty_range_is_refused() {
    assert_eq!(RelayConfig::new(RELAY_IP, 30000, 0, T), Err(ConfigError::NoPairs));
}

#[test]
fn a_range_past_the_port_space_is_refused_and_one_that_ends_on_it_is_not() {
    assert_eq!(
        RelayConfig::new(RELAY_IP, 65534, 2, T),
        Err(ConfigError::PastPortSpace { first_port: 65534, pairs: 2 })
    );
    let last = RelayConfig::new(RELAY_IP, 65534, 1, T).unwrap();
    assert_eq!((last.interface(InterfaceId::FIRST).first_port(), last.pairs()), (65534, 1));
}

#[test]
fn a_zero_inactivity_time_is_refused() {
    assert_eq!(
        RelayConfig::new(RELAY_IP, 30000, 4, Duration::ZERO),
        Err(ConfigError::ZeroInactivity)
    );
}

#[test]
fn the_own_ips_are_the_ports_ip_and_each_one_added_in_any_spelling() {
    let advertised: IpAddr = "203.0.113.2".parse().unwrap();
    let config = RelayConfig::new(RELAY_IP, 30000, 4, T).unwrap().with_own_ip(advertised);
    assert_eq!(config.ip(), RELAY_IP);
    assert!(config.is_own_ip(RELAY_IP));
    assert!(config.is_own_ip(advertised));
    assert!(config.is_own_ip("::ffff:203.0.113.1".parse().unwrap()), "IPv4-mapped spelling");
    assert!(!config.is_own_ip("203.0.113.3".parse().unwrap()));
}

/// On the unspecified IP the host's loopback addresses are the relay's too.
#[test]
fn a_relay_on_the_unspecified_ip_states_the_ips_it_is_reached_at() {
    let unspecified: IpAddr = "0.0.0.0".parse().unwrap();
    let on =
        |own: &[IpAddr]| RelayConfig::reached_at(own.iter().copied(), unspecified, 30000, 4, T);
    assert_eq!(on(&[]), Err(ConfigError::NoOwnIp(unspecified)));
    assert_eq!(on(&[unspecified]), Err(ConfigError::NoOwnIp(unspecified)));
    let config = on(&[RELAY_IP]).unwrap();
    assert_eq!(config.ip(), unspecified);
    assert!(config.is_own_ip(RELAY_IP));
    assert!(config.is_own_ip("127.0.0.1".parse().unwrap()));
    assert!(!config.is_own_ip("203.0.113.3".parse().unwrap()));
    let on_one = RelayConfig::new(RELAY_IP, 30000, 4, T).unwrap();
    assert!(!on_one.is_own_ip("127.0.0.1".parse().unwrap()));
}
