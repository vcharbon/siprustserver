//! What a proxy asked to hold connections refuses before it binds anything.

use async_trait::async_trait;
use sip_net::stream::{ByteStream, Ends, Insecure, PeerName, Secured};
use sip_proxy::registry::simulated::SimulatedWorkerRegistry;
use sip_proxy::registry::WorkerEntry;

use super::*;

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

fn at(address: &str) -> SocketAddr {
    address.parse().expect("an address")
}

fn links() -> Links {
    Links::from(at("127.0.0.1:0").ip())
}

fn tcp() -> OutsideFace {
    OutsideFace::over_tcp(at("198.51.100.1:5060"))
}

fn worker_at(host: &str) -> SimulatedWorkerRegistry {
    let worker = WorkerEntry::alive("w0", ProxyAddr::new(host, 5060));
    SimulatedWorkerRegistry::with_clock(vec![worker], sip_clock::Clock::test_at(0))
}

#[tokio::test]
async fn faces_that_cannot_be_served_are_refused_each_by_its_name() {
    let limits = |change: fn(&mut StreamLimits)| {
        let mut limits = StreamLimits::default();
        change(&mut limits);
        limits
    };
    let slow = LinkLimits { write_within: Duration::from_secs(32), ..LinkLimits::DEFAULT };
    let on = |links| OutsideFaces::linked(links);
    let refused = [
        (OutsideFaces::none().with(tcp()), "no links"),
        (on(links()), "no address"),
        (on(links()).with(tcp()).with(tcp()), "198.51.100.1:5060 is stated twice"),
        (on(links()).with(OutsideFace::over_tcp(at("0.0.0.0:5060"))), "by its address"),
        (on(links()).with(OutsideFace::over_tcp(at("198.51.100.1:0"))), "by its address"),
        (on(links()).with(tcp().queueing(0)), "queue_max is 0"),
        (on(links()).with(tcp().with_limits(limits(|of| of.max_message = 0))), "max_message"),
        (
            on(links()).with(tcp().with_limits(limits(|of| of.max_message += 1))),
            "tcp/198.51.100.1:5060: max_message of the link",
        ),
        (on(Links { limits: slow, ..links() }).with(tcp()), "write_within of the link"),
        (on(Links::from(at("203.0.113.77:0").ip())).with(tcp()), "leave from 203.0.113.77"),
        (on(Links::from(at("[::1]:0").ip())).with(tcp()), "no worker at 192.0.2.10"),
        (
            on(links()).with(tcp().with_limits(limits(|of| of.door.max_connections = usize::MAX))),
            "files open",
        ),
    ];
    for (faces, why) in refused {
        let said = faces.check(&worker_at("192.0.2.10")).expect_err(why).join("\n");
        assert!(said.contains(why), "{why}: {said}");
    }
}

#[tokio::test]
async fn a_worker_listed_by_a_name_is_refused_where_links_need_its_address() {
    let faces = OutsideFaces::linked(links()).with(tcp());
    let faces = faces.with(OutsideFace::over_tls(at("198.51.100.1:5061"), Arc::new(Never)));
    assert_eq!(faces.check(&worker_at("192.0.2.10")), Ok(()));
    let said = faces.check(&worker_at("worker.example")).expect_err("a name").join("\n");
    assert!(said.contains("w0") && said.contains("worker.example"), "{said}");
    assert_eq!(OutsideFaces::none().check(&worker_at("worker.example")), Ok(()), "UDP resolves");
}

/// A Route a peer brings names the address its dialog began at, by its name or its IP
/// address, whichever connection it comes on.
#[test]
fn a_face_knows_every_other_address_of_its_proxy() {
    let stated = |variable: &str| match variable {
        "PROXY_LISTEN" => Some("192.0.2.20:5060".to_string()),
        "PROXY_LISTEN_EXT" => Some("198.51.100.2:5060".to_string()),
        "PROXY_ADVERTISE_EXT" => Some("udp.example:5060".to_string()),
        "PROXY_WORKERS" => Some("w0@192.0.2.10:5060".to_string()),
        "PROXY_HMAC_KEY" => Some("0123456789abcdef0123456789abcdef".to_string()),
        _ => None,
    };
    let cfg = ProxyConfig::from_lookup(&stated, &|| None).expect("reads");
    let secured = OutsideFace::over_tls(at("198.51.100.1:5061"), Arc::new(Never));
    let secured = secured.advertised_as(ProxyAddr::new("sip1.example", 5061));
    let faces = OutsideFaces::linked(links()).with(tcp()).with(secured);
    let known = faces.elsewhere(&cfg, &faces.faces[0]);
    let known: Vec<String> = known.iter().map(ToString::to_string).collect();
    let udp = ["udp.example:5060", "198.51.100.2:5060"];
    assert_eq!(known, [udp, ["sip1.example:5061", "198.51.100.1:5061"]].concat());
}

/// A link bounds no single peer: what bounds one is on unless the host says otherwise.
#[test]
fn each_peer_is_held_to_a_limit_unless_the_host_lifts_it() {
    let faces = OutsideFaces::linked(links());
    assert!(faces.limit.is_some());
    assert!(faces.unlimited().limit.is_none());
}

/// A proxy that holds connections closes them within its drain; one that holds none has
/// nothing to close.
#[test]
fn a_drain_too_short_to_close_the_connections_is_refused() {
    let brief = Duration::from_secs(1);
    let faces = OutsideFaces::linked(links()).with(tcp());
    faces.closing_within(brief).expect_err("they close past it");
    assert_eq!(faces.closing_within(Duration::from_millis(8_800)), Ok(Closing::DEFAULT));
    let soon = Closing { routes_gone_after: brief / 4, before_exit: brief / 4 };
    assert_eq!(faces.closed_by(soon).closing_within(brief), Ok(soon));
    assert!(OutsideFaces::none().closing_within(brief).is_ok());
}
