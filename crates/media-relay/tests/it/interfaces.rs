//! A relay of several interfaces: each side bound on the one it is asked on and
//! its datagrams sent from there, in the clear and secured, on the fabric and on
//! the host's sockets of both families.

use std::net::{IpAddr, Ipv6Addr, SocketAddr, UdpSocket};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use media_relay::{AllocateFailure, MediaSockets, RelayHandle, SideGrant};
use media_relay_core::{
    Component, FarAddress, Interface, InterfaceId, PortPair, RelayConfig, SessionId, Side,
};
use sip_net::{BindUdpOpts, SignalingNetwork};
use sip_net_testkit::SimulatedSignalingNetwork;

const SESSION: SessionId = SessionId(1);
const NAME: &str = "interfaces";
const WEST: &str = "203.0.113.1";
const EAST: &str = "203.0.113.2";
const SIXTH: &str = "2001:db8::1";

fn relay(
    net: &Arc<dyn SignalingNetwork>,
    interfaces: &[(&str, &str, u16, u16)],
    owners: usize,
) -> RelayHandle {
    let interfaces = interfaces.iter().map(|(name, ip, first_port, pairs)| {
        Interface::new(*name, ip.parse().unwrap(), *first_port, *pairs).unwrap()
    });
    let config = RelayConfig::on(interfaces, Duration::from_secs(30)).unwrap();
    let owners = NonZeroUsize::new(owners).unwrap();
    media_relay::spawn_with_owners(net.clone(), config, owners).0
}

fn fabric() -> Arc<dyn SignalingNetwork> {
    Arc::new(SimulatedSignalingNetwork::new(1))
}

async fn open(
    relay: &RelayHandle,
    on: Option<&str>,
    side: Side,
) -> Result<SideGrant, AllocateFailure> {
    relay.open_on(on, SESSION, NAME, side, &[]).await
}

/// Where a side granted `grant` hears on `component`.
fn local(grant: &SideGrant, component: Component) -> SocketAddr {
    SocketAddr::new(grant.ip, grant.ports.port(component))
}

/// The call of a party at `alice` and one at `bob`, side A on `on[0]` and side B
/// on `on[1]`: RTP and RTCP each way, each heard from the relay's address the
/// party sends to, and the two grants.
async fn crossed(
    net: &Arc<dyn SignalingNetwork>,
    relay: &RelayHandle,
    on: [&str; 2],
    [alice, bob]: [&str; 2],
) -> [SideGrant; 2] {
    let a = open(relay, Some(on[0]), Side::A).await.unwrap();
    let b = open(relay, Some(on[1]), Side::B).await.unwrap();
    for (side, party) in [(Side::A, alice), (Side::B, bob)] {
        let far = FarAddress::new(party.parse().unwrap());
        relay.expect_far(SESSION, side, far).await.unwrap();
    }
    for component in [Component::Rtp, Component::Rtcp] {
        let port = |party: &str| {
            let mut at: SocketAddr = party.parse().unwrap();
            at.set_port(at.port() + u16::from(component == Component::Rtcp));
            BindUdpOpts::new(at, 8)
        };
        let alice = net.bind_udp(port(alice)).await.unwrap();
        let bob = net.bind_udp(port(bob)).await.unwrap();
        for (from, to, near, far) in [(&alice, &bob, &a, &b), (&bob, &alice, &b, &a)] {
            from.send_to(&[0x80; 172], local(near, component)).await.unwrap();
            let heard = tokio::time::timeout(Duration::from_secs(1), to.recv()).await;
            let heard = heard.expect("the datagram crosses").unwrap();
            assert_eq!(heard.src, local(far, component), "symmetric, {component:?}");
        }
    }
    [a, b]
}

#[tokio::test(start_paused = true)]
async fn a_side_is_heard_from_its_own_interface_though_both_hold_one_number() {
    for owners in [1, 2] {
        let net = fabric();
        let on = [("west", WEST, 30000, 4), ("east", EAST, 30000, 4)];
        let relay = relay(&net, &on, owners);
        let parties = ["192.0.2.10:4000", "198.51.100.20:5004"];
        let [a, b] = crossed(&net, &relay, ["west", "east"], parties).await;
        let pair = PortPair { rtp: 30000, rtcp: 30001 };
        assert_eq!((a.ip, a.ports), (WEST.parse().unwrap(), pair));
        assert_eq!((b.ip, b.ports), (EAST.parse().unwrap(), pair));
        relay.close().await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn an_ipv4_side_and_an_ipv6_side_face_each_other() {
    let net = fabric();
    let relay = relay(&net, &[("west", WEST, 30000, 4), ("east", SIXTH, 30000, 4)], 1);
    let parties = ["192.0.2.10:4000", "[2001:db8::20]:5004"];
    let [_, b] = crossed(&net, &relay, ["west", "east"], parties).await;
    assert_eq!(b.ip, SIXTH.parse::<IpAddr>().unwrap());
    relay.close().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn two_interfaces_on_one_ip_keep_to_their_ranges() {
    let net = fabric();
    let relay = relay(&net, &[("west", WEST, 30000, 1), ("east", WEST, 30002, 1)], 1);
    let parties = ["192.0.2.10:4000", "198.51.100.20:5004"];
    let [a, b] = crossed(&net, &relay, ["east", "west"], parties).await;
    assert_eq!((a.ports.rtp, b.ports.rtp), (30002, 30000));
    relay.close().await.unwrap();
}

/// A port of the east range another holds costs the east side that pair alone,
/// and an interface whose pairs are all held refuses without the other's help.
#[tokio::test(start_paused = true)]
async fn a_taken_port_or_a_full_range_is_its_interfaces_alone() {
    let net = fabric();
    let relay = relay(&net, &[("west", WEST, 30000, 2), ("east", EAST, 30000, 2)], 1);
    let taken = SocketAddr::new(EAST.parse().unwrap(), 30001);
    let _holder = net.bind_udp(BindUdpOpts::new(taken, 8)).await.unwrap();
    let on = |on, id, side| relay.open_on(Some(on), SessionId(id), "one", side, &[]);
    assert_eq!(on("east", 1, Side::A).await.unwrap().ports.rtp, 30002);
    assert_eq!(on("west", 1, Side::B).await.unwrap().ports.rtp, 30000);
    let full = on("east", 2, Side::A).await;
    assert!(matches!(full, Err(AllocateFailure::Bind(_))), "{full:?}");
    assert_eq!(on("west", 2, Side::A).await.unwrap().ports.rtp, 30002);
    let free = relay.status().await.unwrap().counters.free_pairs;
    assert_eq!(free, 1, "the pair another holds, and no other");
    relay.close().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn an_unknown_interface_or_another_than_the_side_is_on_is_refused() {
    let net = fabric();
    let relay = relay(&net, &[("west", WEST, 30000, 4), ("east", EAST, 30000, 4)], 1);
    let refused = open(&relay, Some("north"), Side::A).await;
    assert!(matches!(refused, Err(AllocateFailure::UnknownInterface(_))), "{refused:?}");
    assert_eq!(relay.status().await.unwrap().counters.sessions, 0);

    let first = open(&relay, Some("east"), Side::A).await.unwrap();
    for other in [Some("west"), Some("north"), None] {
        let refused = open(&relay, other, Side::A).await;
        assert!(matches!(refused, Err(AllocateFailure::HeldOtherwise)), "{other:?} {refused:?}");
    }
    let again = open(&relay, Some("east"), Side::A).await.unwrap();
    assert_eq!((again.ip, again.ports), (first.ip, first.ports));
    let b = open(&relay, None, Side::B).await.unwrap();
    assert_eq!(b.ip, WEST.parse::<IpAddr>().unwrap(), "asked on none, on the first");
    let report = relay.query(SESSION).await.unwrap().unwrap();
    assert_eq!(report.side(Side::B).unwrap().ports.interface, InterfaceId::FIRST);
    relay.close().await.unwrap();
}

/// Kernel sockets: one number bound on two IPv4 addresses and on the host's one
/// IPv6 loopback address, where a datagram is read: the relay's own, so no party
/// of this host can be stated there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_hosts_sockets_of_both_families_stand_side_by_side() {
    let [_, _, high, low] = std::process::id().to_be_bytes();
    let own = |net: u8| format!("127.{net}.{high}.{}", low.clamp(1, 254));
    let first_port = 20_000 + 8 * (u16::from(low) + 1);
    let net: Arc<dyn SignalingNetwork> = Arc::new(MediaSockets);
    let (west, east) = (own(70), own(71));
    let on = [("west", west.as_str()), ("east", &east), ("sixth", "::1")];
    let relay = relay(&net, &on.map(|(name, ip)| (name, ip, first_port, 4)), 1);
    let a = open(&relay, Some("west"), Side::A).await.unwrap();
    let b = open(&relay, Some("east"), Side::B).await.unwrap();
    let other = SessionId(2);
    let sixth = relay.open_on(Some("sixth"), other, "other", Side::A, &[]).await.unwrap();
    assert_eq!((sixth.ip, sixth.ports), (IpAddr::V6(Ipv6Addr::LOCALHOST), a.ports));
    let [alice, bob, stranger] = ["127.0.0.2:0", "127.0.0.3:0", "[::1]:0"].map(|at| {
        let party = UdpSocket::bind(at).unwrap();
        party.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        party
    });
    stranger.send_to(&[0x80; 172], local(&sixth, Component::Rtp)).unwrap();
    for (side, party) in [(Side::A, &alice), (Side::B, &bob)] {
        let far = FarAddress::new(party.local_addr().unwrap());
        relay.expect_far(SESSION, side, far).await.unwrap();
    }
    for (from, to, near, far) in [(&alice, &bob, &a, &b), (&bob, &alice, &b, &a)] {
        from.send_to(&[0x80; 172], local(near, Component::Rtp)).unwrap();
        let (len, src) = to.recv_from(&mut [0; 256]).unwrap();
        assert_eq!((len, src), (172, local(far, Component::Rtp)));
    }
    let report = relay.query(other).await.unwrap().unwrap();
    assert_eq!(report.side(Side::A).unwrap().counters.dropped_not_stated, 1);
    relay.close().await.unwrap();
}
