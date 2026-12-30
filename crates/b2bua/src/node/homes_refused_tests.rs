//! A worker of several homes is refused before anything is spawned: with
//! replication wired on a node alone, whose addresses no other worker has, with an
//! endpoint bound elsewhere than its home, and on one endpoint.

use std::net::SocketAddr;
use std::sync::Arc;

use repl_net::transport::ReplicationNetwork;
use repl_net_testkit::SimulatedReplicationNetwork;
use sip_clock::Clock;
use sip_message::Transport;
use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint};
use sip_net_testkit::SimulatedSignalingNetwork;
use topology::{Membership, Peer, SimulatedMembership};

use super::HomesRefused;
use crate::config::{B2buaConfig, Home};
use crate::node::test_deps::test_deps;
use crate::repl::{AddrResolver, FnPeerResolver, PullerConfig, ReplicatingCallStore, ServeConfig};
use crate::{B2buaCore, ReplicationSetup};

const NORTH: ([u8; 4], u16) = ([192, 0, 2, 10], 5060);
const SOUTH: ([u8; 4], u16) = ([198, 51, 100, 10], 5060);

/// A node whose first home is north, at its own address, and whose second
/// is south.
fn config() -> B2buaConfig {
    let home = |name: &str, (ip, port): ([u8; 4], u16)| Home {
        transport: Transport::Udp,
        name: name.into(),
        ip: SocketAddr::from((ip, port)).ip().try_into().expect("a home address"),
        port,
        contact_host: None,
        contact_port: None,
        realm: None,
    };
    B2buaConfig {
        self_ordinal: "w0".into(),
        sip_local_ip: "192.0.2.10".into(),
        sip_local_port: 5060,
        homes: vec![home("north", NORTH), home("south", SOUTH)],
        ..Default::default()
    }
}

/// One simulated endpoint at each of `addrs`, in order.
async fn endpoints(addrs: &[([u8; 4], u16)]) -> Vec<Box<dyn UdpEndpoint>> {
    let net = SimulatedSignalingNetwork::new(1);
    let mut endpoints = Vec::new();
    for addr in addrs {
        let bound = net.bind_udp(BindUdpOpts::new(SocketAddr::from(*addr), 256)).await;
        endpoints.push(bound.expect("bind the simulated SIP endpoint"));
    }
    endpoints
}

/// Replication wired over a simulated network, the node its only member.
async fn replication(clock: &Clock) -> ReplicationSetup {
    let store = Arc::new(ReplicatingCallStore::new(1, clock.clone()));
    let membership: Arc<dyn Membership> =
        Arc::new(SimulatedMembership::new(vec![Peer::new("w0", "w0")]));
    let addr_resolver: AddrResolver =
        Arc::new(FnPeerResolver(|_: &Peer| SocketAddr::from(([127, 0, 0, 2], 1))));
    let network = SimulatedReplicationNetwork::with_delay(1);
    let listener = network.listen(SocketAddr::from(([127, 0, 0, 2], 9600))).await.unwrap();
    ReplicationSetup {
        network: Arc::new(network),
        membership,
        store,
        listener,
        serve_on: None,
        addr_resolver,
        incarnation_gen: 1,
        puller: PullerConfig::default(),
        serve: ServeConfig::default(),
        replica: crate::node::replica::ReplicaConfig::default(),
        write_path: Default::default(),
        verdict: Default::default(),
        thaw: Default::default(),
        peer_sip: Default::default(),
    }
}

/// Two homes of a node alone with replication wired: refused, naming the two homes.
#[tokio::test(start_paused = true)]
async fn several_homes_on_a_replicated_worker_are_refused() {
    let clock = Clock::test_at(0);
    let mut deps = test_deps(config(), clock.clone(), 1);
    deps.replication = Some(replication(&clock).await);
    let spawned = B2buaCore::spawn_homed(endpoints(&[NORTH, SOUTH]).await, deps, Vec::new(), None);
    assert_eq!(spawned.err(), Some(HomesRefused::Replicated { stated: 2 }));
}

/// The south home's endpoint bound to another port, then to another address:
/// refused, naming the home and the bound address.
#[tokio::test(start_paused = true)]
async fn an_endpoint_bound_elsewhere_than_its_home_is_refused() {
    for elsewhere in [([198, 51, 100, 10], 5080), ([198, 51, 100, 11], 5060)] {
        let deps = test_deps(config(), Clock::test_at(0), 1);
        let given = endpoints(&[NORTH, elsewhere]).await;
        let spawned = B2buaCore::spawn_homed(given, deps, Vec::new(), None);
        let bound = SocketAddr::from(elsewhere);
        let stated = "198.51.100.10:5060".to_string();
        let refused = HomesRefused::Bound { home: "south".into(), stated, bound };
        assert_eq!(spawned.err(), Some(refused));
    }
}

/// Each spawn of one endpoint given two homes, with replication wired and
/// without: refused, naming the two homes.
#[tokio::test(start_paused = true)]
async fn several_homes_on_one_endpoint_are_refused_by_every_spawn_of_one() {
    let clock = Clock::test_at(0);
    for wired in [false, true] {
        let deps = || async {
            let mut deps = test_deps(config(), clock.clone(), 1);
            if wired {
                deps.replication = Some(replication(&clock).await);
            }
            deps
        };
        let one = || async { endpoints(&[NORTH]).await.remove(0) };
        let refused = Some(HomesRefused::OneEndpoint { stated: 2 });
        assert_eq!(B2buaCore::spawn(one().await, deps().await).err(), refused, "spawn");
        let spawned = B2buaCore::spawn_with_services(one().await, deps().await, Vec::new());
        assert_eq!(spawned.err(), refused, "spawn_with_services");
        let spawned = B2buaCore::spawn_with_overload(one().await, deps().await, Vec::new(), None);
        assert_eq!(spawned.err(), refused, "spawn_with_overload");
        #[cfg(feature = "media")]
        {
            let spawned =
                B2buaCore::spawn_anchored(one().await, deps().await, Vec::new(), None, None);
            assert_eq!(spawned.err(), refused, "spawn_anchored");
        }
    }
}

/// A spawn of one endpoint given a configuration that states its one home
/// spawns.
#[tokio::test(start_paused = true)]
async fn one_stated_home_on_one_endpoint_spawns() {
    let mut config = config();
    config.homes.truncate(1);
    let deps = test_deps(config, Clock::test_at(0), 1);
    let spawned = B2buaCore::spawn(endpoints(&[NORTH]).await.remove(0), deps);
    assert!(spawned.is_ok(), "one home on one endpoint");
}

/// A spawn of one endpoint given one stated home that is not the node's own
/// address: refused by the configuration's home check, nothing spawned.
#[tokio::test(start_paused = true)]
async fn one_stated_home_other_than_the_nodes_own_address_is_refused_by_a_spawn_of_one() {
    let mut config = config();
    config.homes.remove(0);
    let deps = test_deps(config.clone(), Clock::test_at(0), 1);
    let spawned = B2buaCore::spawn(endpoints(&[NORTH]).await.remove(0), deps);
    let refused = config.validate_homes().expect_err("south is not the node's own address");
    assert_eq!(spawned.err(), Some(HomesRefused::Config(refused)));
}

/// The south home's endpoint bound to the IPv4-mapped IPv6 spelling of the
/// south address, on a dual-stack socket: its home's.
#[test]
fn an_endpoint_bound_to_its_homes_mapped_address_is_its_homes() {
    let mapped = SocketAddr::from((std::net::Ipv4Addr::from(SOUTH.0).to_ipv6_mapped(), SOUTH.1));
    let bound = [SocketAddr::from(NORTH), mapped];
    assert_eq!(super::check_bound(&config(), bound.into_iter()), Ok(()));
}

#[test]
fn an_endpoint_bound_to_a_wildcard_on_its_homes_port_is_its_homes() {
    let wildcard = SocketAddr::from(([0, 0, 0, 0], 5060));
    let bound = [SocketAddr::from(NORTH), wildcard];
    assert_eq!(super::check_bound(&config(), bound.into_iter()), Ok(()));
}

/// A node stating TLS on an endpoint that secures nothing would signal in clear.
#[tokio::test(start_paused = true)]
async fn a_node_stating_tls_is_refused_an_endpoint_that_secures_nothing() {
    let own = B2buaConfig { sip_transport: Transport::Tls, homes: Vec::new(), ..config() };
    let net = SimulatedSignalingNetwork::new(1);
    let bind = BindUdpOpts::new(SocketAddr::from(NORTH), 64);
    let endpoint = net.bind_stream(sip_net::BindStreamOpts::new(bind)).await.expect("binds");
    let spawned = B2buaCore::spawn(endpoint, test_deps(own, Clock::test_at(0), 1));
    let refused = HomesRefused::Transport { place: 0, stated: Transport::Tls };
    assert_eq!(spawned.err(), Some(refused));
}

/// A node over TCP given a datagram endpoint, and one whose second home alone
/// is: refused, naming the home's place.
#[tokio::test(start_paused = true)]
async fn an_endpoint_that_does_not_carry_its_homes_transport_is_refused() {
    let own = B2buaConfig { sip_transport: Transport::Tcp, homes: Vec::new(), ..config() };
    let mut south = config();
    south.homes[1].transport = Transport::Tcp;
    for (config, at, place) in [(own, vec![NORTH], 0), (south, vec![NORTH, SOUTH], 1)] {
        let deps = test_deps(config, Clock::test_at(0), 1);
        let spawned = B2buaCore::spawn_homed(endpoints(&at).await, deps, Vec::new(), None);
        let refused = HomesRefused::Transport { place, stated: Transport::Tcp };
        assert_eq!(spawned.err(), Some(refused));
    }
}

/// Behind the front proxy a home whose peers use TLS is served on the link, over TCP:
/// one given an endpoint of its own over UDP is refused as any other.
#[test]
fn a_home_behind_the_front_proxy_is_served_on_an_endpoint_over_tcp() {
    let mut config = config();
    config.front = crate::config::Front::single_face("192.0.2.1", 5060);
    config.homes[1].transport = Transport::Tls;
    let carried = |by| super::check_carriers(&config, [Transport::Udp, by].into_iter());
    assert_eq!(carried(Transport::Tcp), Ok(()));
    for other in [Transport::Udp, Transport::Tls] {
        let refused = HomesRefused::Transport { place: 1, stated: Transport::Tcp };
        assert_eq!(carried(other), Err(refused));
    }
}
