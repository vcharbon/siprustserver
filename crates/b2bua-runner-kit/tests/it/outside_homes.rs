//! What a worker asked to serve the outside addresses of its front proxy refuses, each
//! before any socket is bound, and the configuration it states where it does.

use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use b2bua::config::Front;
use b2bua_runner_kit::{Connections, FurtherHome, Links, OutsideHome, RunnerEnv};
use sip_message::Transport;
use sip_net::link::LinkLimits;
use sip_net::stream::{ByteStream, Ends, Insecure, PeerName, Rate, Secured, Securing};
use sip_net::PeerRates;

struct Never;

#[async_trait]
impl Securing for Never {
    async fn accept(&self, _: ByteStream, _: Ends) -> Result<Secured, Insecure> {
        Err(Insecure::Protocol)
    }

    async fn connect(&self, _: ByteStream, _: Ends, _: &PeerName) -> Result<Secured, Insecure> {
        Err(Insecure::Protocol)
    }

    fn expected(&self, _: SocketAddr) -> Vec<PeerName> {
        Vec::new()
    }
}

const OUTSIDE: &str = "198.51.100.1:5061";

/// A worker at `own` behind a proxy that holds connections over TLS at [`OUTSIDE`].
fn behind(own: &str) -> RunnerEnv {
    let stated = |variable: &str| match variable {
        "B2BUA_LISTEN" | "B2BUA_ADVERTISE" => Some(own.to_string()),
        "B2BUA_METRICS" => Some("127.0.0.1:0".to_string()),
        "B2BUA_MODE" => Some("proxied".to_string()),
        "B2BUA_OUTBOUND_PROXY" => Some("192.0.2.20:5060".to_string()),
        "B2BUA_CONTACT_ADDRESS" => Some("198.51.100.1:5060".to_string()),
        _ => None,
    };
    let mut env = RunnerEnv::from_lookup(stated).expect("the environment reads");
    env.first_home = Some("udp".to_string());
    env.outside_homes = vec![outside(OUTSIDE)];
    env
}

fn outside(address: &str) -> OutsideHome {
    OutsideHome::new("trunks", address.parse().expect("an address"), Transport::Tls)
}

fn links() -> Links {
    Links::from(|_| true)
}

#[tokio::test]
async fn a_worker_that_cannot_serve_its_outside_homes_does_not_boot() {
    const OWN: &str = "127.0.0.68:5060";
    let env = |change: fn(&mut RunnerEnv)| {
        let mut env = behind(OWN);
        change(&mut env);
        env
    };
    let linked = || Connections::default().linked(links());
    let rate = Rate { per_second: 1, burst: 1 };
    let limit = Arc::new(PeerRates::new(rate, rate).expect("rates"));
    let no_room = LinkLimits { max_queued: 0, ..LinkLimits::DEFAULT };
    let further = FurtherHome::new("lan", "127.0.0.69:5060".parse().unwrap(), Transport::Udp);
    let mut both = behind(OWN);
    both.further_homes = vec![further];
    let refused = [
        (env(|_| ()), Connections::default(), "no link taken to serve them"),
        (
            env(|env| {
                env.outside_homes.clear();
                env.first_home = None;
            }),
            linked(),
            "no outside home is stated",
        ),
        (env(|env| env.first_home = None), linked(), "the first unnamed"),
        (env(|env| env.addresses.front = Front::Standalone), linked(), "on a standalone worker"),
        (both, linked(), "a further home stated behind the front proxy"),
        (env(|env| env.capture = Some("a.pcapng".into())), linked(), "B2BUA_CAPTURE=a.pcapng"),
        (env(|env| env.outside_homes = vec![outside("0.0.0.0:5061")]), linked(), "a wildcard"),
        (env(|env| env.outside_homes = vec![outside("198.51.100.1:0")]), linked(), "port 0"),
        (
            env(|env| env.outside_homes.push(outside("198.51.100.1:5062"))),
            linked(),
            "home name \"trunks\" names two homes",
        ),
        (
            env(|env| {
                let host = Some("sip1.example".into());
                let twin =
                    OutsideHome { name: "named".into(), contact_host: host, ..outside(OUTSIDE) };
                env.outside_homes.push(twin);
            }),
            linked(),
            "homes \"trunks\" and \"named\" stand for one address",
        ),
        (
            env(|env| env.outside_homes[0].transport = Transport::Udp),
            linked(),
            "datagrams come to the first",
        ),
        (
            env(|env| env.outside_homes[0].contact_host = Some("no host".into())),
            linked(),
            "no host of a Contact",
        ),
        (
            env(|_| ()),
            linked().secured("trunks", Arc::new(Never)),
            "home \"trunks\" is secured by the front proxy, not here",
        ),
        (env(|_| ()), linked().limited_by(limit), "not a worker behind it"),
        (
            env(|_| ()),
            Connections::default().linked(Links { limits: no_room, ..links() }),
            "max_queued of the link is 0",
        ),
    ];
    for (env, connections, why) in refused {
        let said = env.bind_with("outside-homes", &connections).await.err().expect(why);
        assert!(said.contains(why), "{why}: {said}");
        assert!(std::net::UdpSocket::bind(OWN).is_ok(), "{OWN} is bound: {why}");
    }
}

/// The addresses of its Contacts are the proxy's, the port of its sockets its own.
#[test]
fn an_outside_home_states_the_address_of_the_proxy() {
    let mut env = behind("192.0.2.10:5070");
    let mut v6 = OutsideHome::new("v6", "[2001:db8::1]:5061".parse().unwrap(), Transport::Tls);
    v6.realm = Some("carriers".into());
    env.outside_homes.push(v6.clone());
    (v6.name, v6.contact_host) = ("named".into(), Some("sip1.example".into()));
    v6.address.set_port(5062);
    env.outside_homes.push(v6);
    let config = env.worker_config().expect("a configuration");
    let contact = |name| config.home_contact(Some(name));
    assert_eq!(contact("trunks"), ("198.51.100.1", 5061));
    assert_eq!(contact("v6"), ("2001:db8::1", 5061));
    assert_eq!(contact("named"), ("sip1.example", 5062));
    assert_eq!(config.home_address(Some("trunks")), ("192.0.2.10", 5070));
    assert_eq!(config.home_carrier(Some("trunks")), Transport::Tcp);
    assert!(config.is_of_the_realm(Some("v6"), 3) && !config.is_of_the_realm(Some("trunks"), 3));
}
