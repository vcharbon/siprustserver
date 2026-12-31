//! A cluster whose front proxy also holds connections: at each of its outside
//! addresses over TCP or TLS a core of its own takes them, and reaches the workers over
//! one link each ([`sip_net::link`]). Everything over UDP is as without them.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use b2bua_harness::ExternalProxyFace;
use scenario_harness::Harness;
use sip_message::Transport;
use sip_net::link::{
    LinkCounters, LinkLimits, Outside, ProxyLinks, ProxyLinksOpts, WorkerLinks, WorkerLinksOpts,
};
use sip_net::stream::{ByteStreams, TcpStreams, TrustZoneOf};
use sip_net::{UaRole, UdpEndpoint};
use sip_net_testkit::{Dial, Dialling};
use sip_proxy::registry::WorkerRegistry;
use sip_proxy::{IsLinked, ProxyMetrics};
use tokio::task::JoinHandle;

use super::proxy_pair::Instance;
use super::{signalling, FailoverHarness, ProxySut, ReplicatedB2buaSut};
use crate::proxy_reads::HasLink;

/// The Via-branch seed of the core of the first outside address; the next ones count on.
const FIRST_SEED: u64 = 0xC0FF_EE01;

/// How long what is sent on a link stays unacknowledged before it is dead.
pub(crate) const UNACKNOWLEDGED: Duration = LinkLimits::DEFAULT.unacknowledged;

/// The name of the lane, and of the workers' home, of `outside`.
pub(crate) fn name_of(outside: &Outside) -> String {
    format!("{}-{}", outside.transport.in_via().to_ascii_lowercase(), outside.address.port())
}

/// Whether the capture lane `key` is an end of a link: its label names an outside
/// address, where that of a proxy sharing one names the proxy.
pub(crate) fn is_link_lane(key: &str) -> bool {
    let label = key.split_once('#').map(|(_, label)| label);
    label.is_some_and(|label| label.starts_with("tcp-") || label.starts_with("tls-"))
}

/// Where the proxies of a run are.
#[derive(Clone, Default)]
pub(super) struct Doors {
    /// The addresses they hold connections at.
    pub outsides: Vec<Outside>,
    /// Those their links leave from.
    insides: Vec<IpAddr>,
    /// The realm every one of `outsides` is of, if any.
    realm: Option<String>,
}

/// What the proxy holds connections with, ended with it.
pub(super) struct OutsideFaces {
    links: Arc<ProxyLinks>,
    pub(super) listeners: Vec<Arc<dyn UdpEndpoint>>,
    metrics: Vec<Arc<ProxyMetrics>>,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for OutsideFaces {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// How a worker is reached at the proxy's outside addresses.
#[derive(Clone)]
pub(super) struct Linked {
    doors: Doors,
    streams: Arc<dyn ByteStreams>,
}

impl Linked {
    pub(super) fn to(fh: &FailoverHarness) -> Self {
        Self { doors: fh.doors.clone(), streams: fh.link_streams() }
    }

    /// The homes of a worker at `own`: its own, over UDP, and one for each outside
    /// address of the proxy. None beside its own where the proxy holds no connection.
    pub(super) fn homes(&self, own: SocketAddr) -> Vec<b2bua::config::Home> {
        if self.doors.outsides.is_empty() {
            return Vec::new();
        }
        let home = |name: String, transport| b2bua::config::Home {
            name,
            ip: own.ip().try_into().unwrap_or_else(|why| panic!("a worker's home: {why}")),
            port: own.port(),
            transport,
            contact_host: None,
            contact_port: None,
            realm: None,
        };
        let linked = self.doors.outsides.iter().map(|outside| b2bua::config::Home {
            contact_host: Some(outside.address.ip().to_string().parse().expect("a host")),
            contact_port: Some(outside.address.port()),
            realm: self.doors.realm.clone(),
            ..home(name_of(outside), outside.transport)
        });
        std::iter::once(home("udp".into(), Transport::Udp)).chain(linked).collect()
    }
}

impl FailoverHarness {
    /// [`new`](Self::new), the proxy holding connections over `transport` at each of
    /// `outsides`, and the `parties` having theirs over it; everybody else is on UDP.
    /// Over TLS each peer is known by its IP address, over TCP by the zone `zone_of` gives
    /// it, where it is given.
    pub fn over_connections(
        name: &str,
        worker_ordinals: &[&str],
        (transport, outsides): (Transport, &[&str]),
        parties: &[&str],
        zone_of: Option<TrustZoneOf>,
    ) -> Self {
        let (net, faults) = signalling::SignallingFaults::fabric();
        let over_streams: Vec<&str> = outsides.iter().chain(parties).copied().collect();
        let harness = match transport {
            Transport::Tls => {
                Harness::over_connections_of_known_peers_at(name, net.clone(), &over_streams)
            }
            _ => match zone_of {
                Some(zone_of) => {
                    let at = Some(&over_streams[..]);
                    Harness::over_connections_of_zones(name, net.clone(), zone_of, at)
                }
                None => Harness::over_connections_at(name, net.clone(), &over_streams),
            },
        };
        let mut fh = Self::over(name, worker_ordinals, harness, (net, faults));
        let outside = |at: &&str| Outside {
            transport,
            address: at.parse().unwrap_or_else(|why| panic!("bad addr {at:?}: {why}")),
        };
        fh.doors.outsides = outsides.iter().map(outside).collect();
        let sockets = TcpStreams::default();
        fh.sip_net.streams().unacknowledged_within(sockets.unacknowledged);
        fh.sip_net.streams().idle_dead_within(sockets.idle_dead_within());
        fh
    }

    /// The outside addresses are one door to a peer.
    pub fn of_one_realm(mut self) -> Self {
        self.doors.realm = Some("outside".into());
        self
    }

    /// Every connection leaves from a port used once and none opens to `party`, as to one
    /// behind a NAT: it is reached on the connections it opened alone.
    pub fn is_reached_by_nobody(&self, party: SocketAddr) {
        self.sip_net.streams().dial_from(Dialling::Ephemeral);
        self.sip_net.streams().set_dial(party, Dial::Refused);
    }

    /// `party` opens a connection to the proxy at `outside`.
    pub async fn connects(&self, party: SocketAddr, outside: SocketAddr) {
        self.sip_net.connect(party, outside).await;
        self.advance(Duration::from_millis(10)).await;
    }

    /// No connect to `party` is ever answered; those it opened stay.
    pub fn is_silent(&self, party: SocketAddr) {
        self.sip_net.streams().set_dial(party, Dial::Unanswered);
    }

    /// The connections of `party` to the proxy at `outside` break, and none opens to
    /// `party` again.
    pub fn is_lost_to(&self, party: SocketAddr, outside: SocketAddr) {
        let streams = self.sip_net.streams();
        streams.set_dial(party, Dial::Refused);
        assert!(streams.reset(party, outside) > 0, "{party} had a connection to {outside}");
    }

    /// The link between `worker` and `proxy` is reset, and may be opened again.
    pub fn reset_link(&self, worker: SocketAddr, proxy: SocketAddr) {
        assert!(self.sip_net.streams().reset(worker, proxy) > 0, "{worker} had a link");
    }

    /// Every byte between `worker` and `proxy` is lost, and no connect to `worker` answered.
    pub(super) fn silence_link(&self, worker: SocketAddr, proxy: SocketAddr) {
        let streams = self.sip_net.streams();
        streams.set_dial(worker, Dial::Unanswered);
        streams.stall(worker, proxy);
    }

    /// Connections open to `party` again.
    pub fn is_reached_again(&self, party: SocketAddr) {
        self.sip_net.streams().set_dial(party, Dial::Answered);
    }

    /// What the links run over, at the proxy and at the workers.
    pub(super) fn link_streams(&self) -> Arc<dyn ByteStreams> {
        Arc::new(self.sip_net.streams().giving_up_after(UNACKNOWLEDGED))
    }

    /// `proxy` holding connections at each outside address of this
    /// harness: a core each, which routes on the registry of `proxy`.
    pub(super) async fn hold_connections(&mut self, proxy: &mut ProxySut) {
        let (inside, every) = (proxy.addr, 0..self.doors.outsides.len());
        self.hold_connections_at(proxy, inside, every, None).await;
    }

    /// `proxy` holding connections at the outside addresses `held`, by their places, its
    /// links leaving from `inside`; `beside` names it where another proxy holds them too.
    pub(super) async fn hold_connections_at(
        &mut self,
        proxy: &mut ProxySut,
        inside: SocketAddr,
        held: std::ops::Range<usize>,
        beside: Option<Instance>,
    ) {
        if held.is_empty() {
            return;
        }
        let own_seeds = beside.map_or(0, |which| which.id_seed() << 8);
        let first_seed = FIRST_SEED + own_seeds + held.start as u64;
        self.doors.insides.push(inside.ip());
        let held = self.doors.outsides[held].to_vec();
        let opts = ProxyLinksOpts {
            local: inside,
            outsides: held.clone(),
            workers: proxy.registry.places(),
            limits: LinkLimits::DEFAULT,
            clock: self.clock.clone(),
        };
        let links = Arc::new(ProxyLinks::open(self.link_streams(), opts));
        let roles = || std::collections::HashSet::from([UaRole::Proxy]);
        let (mut metrics, mut tasks) = (Vec::new(), Vec::new());
        let label = beside.map(Instance::label);
        let mut listeners: Vec<(SocketAddr, Arc<dyn UdpEndpoint>)> = Vec::new();
        for outside in &held {
            let (lane, listen) =
                (format!("proxy-{}", name_of(outside)), outside.address.to_string());
            let (endpoint, addr) = match label {
                Some(label) => self.harness.bind_sut_on_lane(&lane, &listen, label, roles()).await,
                None => self.harness.bind_sut_with_roles(&lane, &listen, roles()).await,
            };
            assert!(links.tell_of(*outside, &*endpoint), "{lane} tells of what opens there");
            listeners.push((addr, endpoint.into()));
        }
        let faces = held.into_iter().zip(listeners.clone()).zip(links.endpoints());
        for (seed, ((outside, (addr, endpoint)), link)) in (first_seed..).zip(faces) {
            let name = name_of(&outside);
            let lane = format!("proxy-{name}");
            let link = self.harness.adopt_sut(&format!("{lane}-link"), link, &name, roles());
            let own_lane =
                label.map_or_else(|| addr.to_string(), |label| format!("{addr}#{label}"));
            let lanes = [own_lane, format!("{inside}#{name}")];
            self.relay_lanes.extend(lanes.iter().cloned());
            let while_it_lives = Arc::downgrade(&links);
            let has_link: HasLink = Arc::new(move |worker| {
                while_it_lives.upgrade().is_some_and(|links| links.serves(worker))
            });
            self.views.watch_proxy(lanes, proxy.registry.clone(), Some(has_link));
            let others = self.doors.outsides.iter().map(|other| other.address);
            let also_at = others.filter(|other| *other != addr).collect();
            let of_links = links.clone();
            let is_linked: IsLinked = Arc::new(move |worker| {
                worker.to_socket_addr().is_some_and(|at| of_links.serves(at))
            });
            let is_linked = Some(is_linked);
            let elsewhere = listeners.iter().filter(|(other, _)| *other != addr);
            let beside = elsewhere.cloned().collect();
            let endpoint: Box<dyn UdpEndpoint> = Box::new(endpoint);
            let parts = proxy.node.enter(|| {
                b2bua_harness::spawn_proxy_over(
                    proxy.registry.clone(),
                    (link, proxy.addr),
                    Some(ExternalProxyFace { endpoint, addr, also_at, is_linked, beside }),
                    self.clock.clone(),
                    seed,
                    self.proxy_limits.clone(),
                )
            });
            self.harness.remains.watch_proxy(addr, parts.metrics.clone());
            metrics.push(parts.metrics);
            tasks.push(parts.task);
        }
        let listeners = listeners.into_iter().map(|(_, listener)| listener).collect();
        proxy.connections = Some(OutsideFaces { links, listeners, metrics, tasks });
    }

    /// The lanes of the links of every worker of the run, at its end of them.
    pub(crate) fn worker_link_lanes(&self) -> std::collections::HashSet<String> {
        self.link_lanes(self.all_worker_sip_addrs.iter().copied()).collect()
    }

    /// The lanes of the links of the workers at `at`.
    pub(super) fn link_lanes<'a>(
        &'a self,
        at: impl Iterator<Item = SocketAddr> + 'a,
    ) -> impl Iterator<Item = String> + 'a {
        at.flat_map(|at| self.doors.outsides.iter().map(move |o| format!("{at}#{}", name_of(o))))
    }
}

impl ProxySut {
    /// Whether the link of the worker at `address` is open.
    pub fn is_linked_to(&self, address: SocketAddr) -> bool {
        self.connections.as_ref().is_some_and(|held| held.links.serves(address))
    }

    /// What the proxy's ends of its links counted; nothing where it holds none.
    pub fn link_counters(&self) -> LinkCounters {
        self.connections.as_ref().map(|held| held.links.counters()).unwrap_or_default()
    }

    /// The metrics of the core of each outside address, in their order.
    pub fn outside_metrics(&self) -> &[Arc<ProxyMetrics>] {
        self.connections.as_ref().map_or(&[], |held| &held.metrics)
    }
}

impl ReplicatedB2buaSut {
    /// The endpoints of the homes of this worker's next incarnation beyond its own, in
    /// their order, each the end of every link for one outside address.
    pub(super) async fn linked_endpoints(&self) -> Vec<Box<dyn UdpEndpoint>> {
        let outsides = self.linked.doors.outsides.clone();
        if outsides.is_empty() {
            return Vec::new();
        }
        let proxies = self.linked.doors.insides.clone();
        let realm = self.linked.doors.realm.as_deref();
        let by_realm = outsides.iter().map(|outside| (outside.address, realm));
        let opts = WorkerLinksOpts {
            local: self.sip_addr,
            outsides: outsides.clone(),
            may_be_proxy: Arc::new(move |ip| proxies.contains(&ip)),
            limits: LinkLimits::DEFAULT,
            clock: self.clock.clone(),
            doors: sip_net::link::doors(by_realm),
        };
        let links = WorkerLinks::listen(self.linked.streams.clone(), opts)
            .await
            .unwrap_or_else(|why| panic!("{} listens for links: {why}", self.ordinal));
        let recorded = |(outside, link): (&Outside, Box<dyn UdpEndpoint>)| {
            let label = name_of(outside);
            let name = format!("{}-{label}", self.sip_name);
            let roles = std::collections::HashSet::from([UaRole::Uac, UaRole::Uas]);
            self.harness.adopt_sut(&name, link, &label, roles)
        };
        outsides.iter().zip(links.endpoints()).map(recorded).collect()
    }
}
