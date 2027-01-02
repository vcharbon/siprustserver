//! A relay of several interfaces: what of them is refused, each one's range apart
//! from the others', and the sides of a session each on its own.

use std::net::{IpAddr, SocketAddr};

use media_relay_core::{
    AllocateError, Component, ConfigError, Crossing, Directory, ExpectFarError, FarAddress,
    Interface, InterfaceId, LocalPort, MediaSessions, Place, PortPair, RelayConfig, SessionId,
    Side, SideCounters,
};

use crate::support::{addr, at_ms, ALICE, INACTIVITY, RTP_LEN, SESSION};

const V4: &str = "203.0.113.1";
const OTHER_V4: &str = "203.0.113.2";
const V6: &str = "2001:db8::1";
const BOB_V6: &str = "[2001:db8::20]:5004";

fn interface(name: &str, ip: &str, first_port: u16, pairs: u16) -> Interface {
    Interface::new(name, ip.parse().unwrap(), first_port, pairs).unwrap()
}

fn relay_on<const N: usize>(interfaces: [Interface; N]) -> Result<RelayConfig, ConfigError> {
    RelayConfig::on(interfaces, INACTIVITY)
}

#[test]
fn interfaces_one_host_cannot_bind_or_no_side_can_be_asked_on_are_refused() {
    let west = || interface("west", V4, 30000, 4);
    let shared = Err(ConfigError::PortsShared("west".into(), "east".into()));
    for (ip, first_port, pairs) in [
        (V4, 30000, 4),
        (V4, 30006, 8),
        (V4, 29000, 501),
        (V4, 29000, 2000),
        ("::ffff:203.0.113.1", 30002, 1),
    ] {
        let east = interface("east", ip, first_port, pairs);
        assert_eq!(relay_on([west(), east]), shared, "{ip} {first_port} {pairs}");
    }
    for (ip, first_port, pairs) in
        [(V4, 30008, 4), (V4, 29000, 500), (OTHER_V4, 30000, 4), (V6, 30000, 4)]
    {
        let east = interface("east", ip, first_port, pairs);
        assert!(relay_on([west(), east]).is_ok(), "{ip} {first_port} {pairs}");
    }
    let twice = relay_on([west(), interface("west", OTHER_V4, 30000, 4)]);
    assert_eq!(twice, Err(ConfigError::NamedTwice("west".into())));
    for everywhere in ["0.0.0.0", "::"] {
        let refused = relay_on([west(), interface("east", everywhere, 40000, 4)]);
        assert_eq!(refused, Err(ConfigError::UnspecifiedInterface("east".into())));
    }
    assert_eq!(relay_on([]), Err(ConfigError::InterfaceCount));
}

#[test]
fn an_interface_hands_out_its_own_ports_and_runs_out_alone() {
    let config = relay_on([interface("west", V4, 30000, 1), interface("east", V6, 30000, 2)]);
    let config = config.unwrap();
    assert_eq!(config.pairs(), 3);
    let [west, east] = ["west", "east"].map(|name| config.interface_named(name).unwrap());
    assert_eq!((west, config.interface_named("north")), (InterfaceId::FIRST, None));
    assert_eq!(config.interface(east).ip(), V6.parse::<IpAddr>().unwrap());

    let mut directory = Directory::new(config);
    let pair = PortPair { rtp: 30000, rtcp: 30001 };
    assert_eq!(directory.allocate(SESSION, Side::A, west), Ok(pair.on(west)));
    assert_eq!(directory.allocate(SESSION, Side::B, east), Ok(pair.on(east)), "the same numbers");
    let late = SessionId(2);
    assert_eq!(directory.next_pair(west), None);
    assert_eq!(directory.allocate(late, Side::A, west), Err(AllocateError::Exhausted));
    let second = PortPair { rtp: 30002, rtcp: 30003 };
    assert_eq!(directory.allocate(late, Side::A, east), Ok(second.on(east)));
    assert_eq!(directory.free_pairs(), 0);

    directory.release(SESSION);
    let free: Vec<_> = directory.free().map(|(on, free)| (on.name(), free)).collect();
    assert_eq!(free, [("west", 1), ("east", 1)], "each pair goes back where it is from");
    assert_eq!(directory.next_pair(west), Some(pair));
}

#[test]
fn a_datagram_leaves_from_the_other_sides_interface_though_both_hold_one_number() {
    let config = relay_on([interface("west", V4, 30000, 4), interface("east", V6, 30000, 4)]);
    let config = config.unwrap();
    let east = config.interface_named("east").unwrap();
    let mut media = MediaSessions::new(config);
    let pair = PortPair { rtp: 30000, rtcp: 30001 };
    media.open_side(SESSION, Side::A, pair.on(InterfaceId::FIRST), at_ms(0));
    media.open_side(SESSION, Side::B, pair.on(east), at_ms(0));
    for (side, far) in [(Side::A, ALICE), (Side::B, BOB_V6)] {
        media.expect_far(SESSION, side, FarAddress::new(addr(far)), at_ms(0)).unwrap();
    }
    for (side, src, leaves, to) in
        [(Side::A, ALICE, east, BOB_V6), (Side::B, BOB_V6, InterfaceId::FIRST, ALICE)]
    {
        let place = Place { session: SESSION, side, component: Component::Rtp };
        let crossed = media.cross(place, addr(src), &[0x80; RTP_LEN], &mut Vec::new(), at_ms(1));
        let Crossing::Send { from, to: sent_to, .. } = crossed else { panic!("{crossed:?}") };
        assert_eq!(from, LocalPort { interface: leaves, port: 30000 }, "{side:?}");
        assert_eq!(sent_to, addr(to));
    }
    let report = media.query(SESSION).unwrap();
    assert_eq!(report.side(Side::B).unwrap().ports, pair.on(east));
}

#[test]
fn no_side_is_stated_at_an_ip_of_any_interface() {
    let config = relay_on([interface("west", V4, 30000, 4), interface("east", V6, 30000, 4)]);
    let mut media = MediaSessions::new(config.unwrap());
    media.open_side(
        SESSION,
        Side::A,
        PortPair { rtp: 30000, rtcp: 30001 }.on(InterfaceId::FIRST),
        at_ms(0),
    );
    for own in [V4, V6] {
        let own = SocketAddr::new(own.parse().unwrap(), 30002);
        let refused = media.expect_far(SESSION, Side::A, FarAddress::new(own), at_ms(0));
        assert_eq!(refused, Err(ExpectFarError::OwnAddress(own)));
    }
}

#[test]
fn what_an_interfaces_sides_count_is_its_own_and_stays_when_they_go() {
    let config = relay_on([interface("west", V4, 30000, 4), interface("east", V6, 30000, 4)]);
    let config = config.unwrap();
    let east = config.interface_named("east").unwrap();
    let mut media = MediaSessions::new(config);
    let (closed, forgotten) = (SessionId(1), SessionId(2));
    for (session, rtp) in [(closed, 30000), (forgotten, 30002)] {
        let pair = PortPair { rtp, rtcp: rtp + 1 };
        media.open_side(session, Side::A, pair.on(InterfaceId::FIRST), at_ms(0));
        media.open_side(session, Side::B, pair.on(east), at_ms(0));
        for (side, far) in [(Side::A, ALICE), (Side::B, BOB_V6)] {
            media.expect_far(session, side, FarAddress::new(addr(far)), at_ms(0)).unwrap();
        }
        for (side, far, times) in [(Side::A, ALICE, 3), (Side::B, BOB_V6, 1)] {
            let place = Place { session, side, component: Component::Rtp };
            for _ in 0..times {
                media.cross(place, addr(far), &[0x80; RTP_LEN], &mut Vec::new(), at_ms(1));
            }
        }
    }
    let crossed = |media: &MediaSessions| -> Vec<[u64; 4]> {
        let of = |on: &SideCounters| {
            [on.received.packets, on.received.bytes, on.sent.packets, on.sent.bytes]
        };
        media.traffic().iter().map(of).collect()
    };
    let len = RTP_LEN as u64;
    let both = [[6, 6 * len, 2, 2 * len], [2, 2 * len, 6, 6 * len]];
    assert_eq!(crossed(&media), both);
    media.close(closed);
    media.forget(forgotten);
    assert_eq!(crossed(&media), both, "with no session held");
}
