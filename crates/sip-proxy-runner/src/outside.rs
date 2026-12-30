//! [`OutsideFaces`]: the addresses at which the proxy holds the connections of its peers
//! over TCP and TLS, beside its UDP faces, and the links that carry them to the workers
//! (ADR-0090). A host states them in code, with what secures each and what limits its
//! peers; the binary states none. A core of its own serves each address, over the state
//! every core of the proxy shares ([`SharedRouting`]).
//!
//! All is checked before a socket is bound ([`OutsideFaces::check`]), and a proxy that
//! cannot serve every one of them serves none.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use sip_message::Transport;
use sip_net::link::{self, LinkLimits, Outside, ProxyLinks, ProxyLinksOpts};
use sip_net::listeners::{self, Listener};
use sip_net::stream::{open_files, Securing, TrustZoneOf};
use sip_net::types::{BindUdpOpts, PreIngressAction, PreIngressHook};
use sip_net::{
    BindError, BindStreamOpts, MessageLimit, PeerRates, SignalingNetwork, StreamLimits, Traffic,
    UdpEndpoint,
};
use sip_proxy::message_limit::limited;
use sip_proxy::registry::WorkerRegistry;
use sip_proxy::{Closing, ExternalFaceParts, IsLinked, ProxyAddr, ProxyCore, RoutingStrategy};
use tokio::runtime::Handle;

use crate::binds::bind_with_retry;
use crate::config::ProxyConfig;
use crate::shards::SharedRouting;

/// The messages that wait to be taken at one outside address by default, all its
/// connections together.
const DEFAULT_QUEUE_MAX: usize = 8_192;

/// An address at which peers connect.
#[derive(Clone)]
pub struct OutsideFace {
    address: SocketAddr,
    advertise: ProxyAddr,
    limits: StreamLimits,
    queue_max: usize,
    /// What secures its connections: those of TCP alone have none.
    securing: Option<Arc<dyn Securing>>,
    zone_of: Option<TrustZoneOf>,
}

impl OutsideFace {
    /// Plain TCP at `address`, which its peers and the workers know it by.
    pub fn over_tcp(address: SocketAddr) -> Self {
        Self {
            address,
            advertise: ProxyAddr::from(address),
            limits: StreamLimits::default(),
            queue_max: DEFAULT_QUEUE_MAX,
            securing: None,
            zone_of: None,
        }
    }

    /// Its peers, over TCP, told apart by the trust zone `zone_of` gives their address: what
    /// one zone sends is of no call of another. The proxies of a deployment tell alike.
    /// Over TLS a peer proves its name and no zone is read.
    pub fn zoned_by(self, zone_of: TrustZoneOf) -> Self {
        Self { zone_of: Some(zone_of), ..self }
    }

    /// TLS at `address`, secured by `securing`: a `sip_tls::Tls`, whose certificates and
    /// peers the host may replace while it serves.
    pub fn over_tls(address: SocketAddr, securing: Arc<dyn Securing>) -> Self {
        Self { securing: Some(securing), ..Self::over_tcp(address) }
    }

    /// Stated as `advertise` on the Via and Record-Route its peers read: a name its
    /// certificate shows, or a public address.
    pub fn advertised_as(self, advertise: ProxyAddr) -> Self {
        Self { advertise, ..self }
    }

    pub fn with_limits(self, limits: StreamLimits) -> Self {
        Self { limits, ..self }
    }

    /// `queue_max` messages may wait to be taken, all its connections together.
    pub fn queueing(self, queue_max: usize) -> Self {
        Self { queue_max, ..self }
    }

    fn outside(&self) -> Outside {
        let transport = if self.securing.is_some() { Transport::Tls } else { Transport::Tcp };
        Outside { transport, address: self.address }
    }

    /// Its name in the logs and the metrics.
    fn name(&self) -> String {
        let Outside { transport, address } = self.outside();
        format!("{}/{address}", transport.in_via().to_ascii_lowercase())
    }

    fn check(&self, links: &LinkLimits) -> Result<(), String> {
        let named = |why: String| format!("{}: {why}", self.name());
        if self.address.ip().to_canonical().is_unspecified() || self.address.port() == 0 {
            return Err(named("the workers know it by its address: state the one".to_string()));
        }
        if self.queue_max == 0 {
            return Err(named("its queue_max is 0: it would take nothing".to_string()));
        }
        self.limits.validate().map_err(named)?;
        links.carries(self.limits.max_message).map_err(named)
    }
}

/// How the proxy links to its workers.
#[derive(Debug, Clone, Copy)]
pub struct Links {
    /// The IP address they leave from, by which each worker knows this proxy: this node's
    /// own, never one that moves between proxies, as the answers of a worker come back to
    /// it. An unspecified one leaves the choice to the kernel, as for the probes.
    pub from: IpAddr,
    /// How soon the kernel finds a dead one is among them.
    pub limits: LinkLimits,
}

impl Links {
    pub fn from(from: IpAddr) -> Self {
        Self { from, limits: LinkLimits::default() }
    }

    /// `Err` where nothing leaves from its address, or not to a worker `registry` lists.
    fn leave_from(&self, registry: &dyn WorkerRegistry) -> Result<(), String> {
        let from = self.from.to_canonical();
        let named = |why: String| format!("the links leave from {from}: {why}");
        let workers = registry.probed();
        let addresses = workers.iter().filter_map(|worker| worker.address.to_socket_addr());
        let mut addresses = addresses.map(|at| at.ip().to_canonical());
        if let Some(worker) = addresses.find(|worker| worker.is_ipv4() != from.is_ipv4()) {
            return Err(named(format!("no worker at {worker} is reached from there")));
        }
        std::net::TcpListener::bind((from, 0)).map(drop).map_err(|e| named(e.to_string()))
    }
}

/// Every address at which the proxy holds connections.
#[derive(Clone)]
pub struct OutsideFaces {
    faces: Vec<OutsideFace>,
    links: Option<Links>,
    traffic: Arc<Traffic>,
    limit: Option<Arc<dyn MessageLimit>>,
    closing: Closing,
}

impl OutsideFaces {
    /// None: the proxy serves UDP alone.
    pub fn none() -> Self {
        Self {
            faces: Vec::new(),
            links: None,
            traffic: Arc::default(),
            limit: None,
            closing: Closing::DEFAULT,
        }
    }

    /// None yet, the workers linked to as `links` says, each peer held to the default
    /// [`PeerRates`]: a link has no other bound on what one peer sends a worker.
    pub fn linked(links: Links) -> Self {
        Self { links: Some(links), ..Self::none() }.limited_by(Arc::new(PeerRates::default()))
    }

    pub fn with(mut self, face: OutsideFace) -> Self {
        self.faces.push(face);
        self
    }

    /// The peers counted in `traffic`: how many apart, and in which groups.
    pub fn counted_in(self, traffic: Arc<Traffic>) -> Self {
        Self { traffic, ..self }
    }

    /// The messages of each peer, at every address, held to `limit`: a [`PeerRates`], or
    /// one of the host's own.
    pub fn limited_by(self, limit: Arc<dyn MessageLimit>) -> Self {
        Self { limit: Some(limit), ..self }
    }

    /// No peer held to any but the bounds of its connections: one can fill the event queue
    /// of a worker, which then drops the datagrams of others.
    pub fn unlimited(self) -> Self {
        Self { limit: None, ..self }
    }

    /// Told to stop, the proxy closes its connections as `closing` says, within its drain
    /// (`PROXY_DRAIN_GRACE_MS`): once its addresses are led to another proxy, or its peers
    /// connect to it again and not to that one until its exit.
    pub fn closed_by(self, closing: Closing) -> Self {
        Self { closing, ..self }
    }

    /// How a proxy whose drain lasts `grace` closes its connections; `Err` where it cannot.
    pub(crate) fn closing_within(&self, grace: Duration) -> Result<Closing, String> {
        if !self.is_empty() {
            self.closing.fits(grace)?;
        }
        Ok(self.closing)
    }

    pub fn len(&self) -> usize {
        self.faces.len()
    }

    pub fn is_empty(&self) -> bool {
        self.faces.is_empty()
    }

    /// Why the proxy `registry` lists the workers of cannot serve these: every reason, one
    /// line each. The process is allowed the files they may open, or refused.
    pub fn check(&self, registry: &dyn WorkerRegistry) -> Result<(), Vec<String>> {
        let Some(links) = self.links.filter(|_| !self.faces.is_empty()) else {
            let stated = !self.faces.is_empty() || self.links.is_some();
            let half = "outside addresses are stated and no links, or links and no address";
            return if stated { Err(vec![half.to_string()]) } else { Ok(()) };
        };
        let mut wrong: Vec<String> = Vec::new();
        wrong.extend(links.limits.validate().err());
        wrong.extend(links.leave_from(registry).err());
        wrong.extend(self.faces.iter().filter_map(|face| face.check(&links.limits).err()));
        for (nth, face) in self.faces.iter().enumerate() {
            if self.faces.iter().take(nth).any(|earlier| earlier.address == face.address) {
                wrong.push(format!("{} is stated twice", face.address));
            }
        }
        let unplaced =
            registry.probed().into_iter().filter(|w| w.address.to_socket_addr().is_none());
        wrong.extend(unplaced.map(|worker| {
            format!(
                "worker {} at {} is listed by a name: a link needs its IP address",
                worker.id, worker.address
            )
        }));
        if wrong.is_empty() {
            wrong.extend(open_files::enough_for(self.faces.iter().map(|face| face.limits)).err());
        }
        if wrong.is_empty() {
            Ok(())
        } else {
            Err(wrong)
        }
    }
}

/// The outside addresses, served: what the metrics read of them.
pub struct Served {
    pub cores: Vec<ProxyCore>,
    pub shown: Shown,
}

/// What `/metrics` shows of the connections.
#[derive(Clone, Default)]
pub struct Shown {
    pub traffic: Arc<Traffic>,
    pub listeners: Arc<[Listener]>,
    pub links: Option<ProxyLinks>,
}

impl Shown {
    /// The exposition of [`Traffic`], [`listeners`] and [`link::families`]: the families
    /// alone where the proxy holds no connection.
    pub fn prometheus_text(&self) -> String {
        let counted = self.links.as_ref().map(ProxyLinks::counters).unwrap_or_default();
        let mut text = self.traffic.prometheus_text();
        text.push_str(&listeners::prometheus_text(&self.listeners));
        text.push_str(&link::families::prometheus_text(counted, &[]));
        text
    }
}

impl OutsideFaces {
    /// A listener bound at each address, the links open, and a core for each, the shards
    /// `first_shard` and on of `shared`. `placing` is the strategy of a core that gives
    /// new calls to the workers it is told are linked. `Err` is the refusal of the boot.
    pub async fn serve(
        self,
        net: &dyn SignalingNetwork,
        (cfg, shared): (&ProxyConfig, &SharedRouting),
        placing: impl Fn(IsLinked) -> Arc<dyn RoutingStrategy>,
        first_shard: usize,
    ) -> Result<Served, String> {
        let Some(links) = self.links.filter(|_| !self.faces.is_empty()) else {
            return Ok(Served { cores: Vec::new(), shown: Shown::default() });
        };
        let mut listeners: Vec<Listener> = Vec::with_capacity(self.faces.len());
        for face in &self.faces {
            listeners.push((face.name(), self.listen(net, (cfg, shared), face).await?));
        }
        let opts = ProxyLinksOpts {
            local: SocketAddr::new(links.from, 0),
            outsides: self.faces.iter().map(OutsideFace::outside).collect(),
            workers: shared.registry.places(),
            limits: links.limits,
            clock: shared.clock.clone(),
        };
        let links = ProxyLinks::open(Arc::new(links.limits.sockets()), opts);
        for (face, (name, listener)) in self.faces.iter().zip(&listeners) {
            if !links.tell_of(face.outside(), listener) {
                return Err(format!("{name} tells of no connection opened there"));
            }
        }
        let of_links = links.clone();
        let is_linked: IsLinked =
            Arc::new(move |worker| worker.to_socket_addr().is_some_and(|at| of_links.serves(at)));
        let served = self.faces.iter().zip(&listeners).zip(links.endpoints());
        let cores = (first_shard..).zip(served).map(|(shard, ((face, (_, listener)), link))| {
            let endpoint: Box<dyn UdpEndpoint> = Box::new(listener.clone());
            let face_parts = ExternalFaceParts { endpoint, advertised: face.advertise.clone() };
            shared
                .core(shard, placing(is_linked.clone()))
                .external_face(face_parts)
                .linked_by(is_linked.clone())
                .also_at(self.elsewhere(cfg, face))
                .beside(self.listeners_beside(face, &listeners))
                .build(link)
        });
        let cores = cores.collect();
        for face in &self.faces {
            tracing::info!(face = %face.name(), advertise = %face.advertise, "listening for connections");
        }
        let shown =
            Shown { traffic: self.traffic, listeners: listeners.into(), links: Some(links) };
        Ok(Served { cores, shown })
    }

    async fn listen(
        &self,
        net: &dyn SignalingNetwork,
        (cfg, shared): (&ProxyConfig, &SharedRouting),
        face: &OutsideFace,
    ) -> Result<Arc<dyn UdpEndpoint>, String> {
        let hook: PreIngressHook = match &self.limit {
            None => Arc::new(|_, _, _| PreIngressAction::Accept),
            Some(limit) => limited(
                limit.clone(),
                self.traffic.clone(),
                shared.refusals.clone(),
                shared.clock.clone(),
                shared.parser.clone(),
            ),
        };
        let bind = BindUdpOpts::new(face.address, face.queue_max)
            .with_pre_ingress(hook)
            .with_clock(shared.clock.clone());
        let opts =
            BindStreamOpts::new(bind).with_limits(face.limits).counted_in(self.traffic.clone());
        let securing_on = face.securing.as_ref().map(|_| securing_thread()).transpose()?;
        let (securing, zone_of) = (face.securing.clone(), face.zone_of.clone());
        let opts = BindStreamOpts { securing, zone_of, securing_on, ..opts };
        let (interval, deadline) = (cfg.bind_retry_interval, cfg.bind_retry_deadline);
        let is_in_use = |e: &BindError| e.is_addr_in_use();
        let name = face.name();
        let bind = || net.bind_stream(opts.clone());
        let bound = bind_with_retry(&name, face.address, interval, deadline, is_in_use, bind);
        Ok(bound.await?.into())
    }

    /// The `listeners`, in the order of the faces, but `face`'s own, by the address each is
    /// stated to the workers by.
    fn listeners_beside(
        &self,
        face: &OutsideFace,
        listeners: &[Listener],
    ) -> Vec<(SocketAddr, Arc<dyn UdpEndpoint>)> {
        let others = self.faces.iter().zip(listeners);
        let others = others.filter(|(other, _)| other.address != face.address);
        others.map(|(other, (_, listener))| (other.outside().address, listener.clone())).collect()
    }

    /// The addresses peers may know this proxy by, stated or bound, but `face`'s own.
    fn elsewhere(&self, cfg: &ProxyConfig, face: &OutsideFace) -> Vec<ProxyAddr> {
        let udp = cfg.external.iter().map(|external| (external.advertise.clone(), external.listen));
        let others = self.faces.iter().filter(|other| other.address != face.address);
        let others = others.map(|other| (other.advertise.clone(), other.address));
        udp.chain(others).flat_map(|(stated, bound)| [stated, bound.into()]).collect()
    }
}

/// The runtime handshakes run on, one thread for the process's life, so that a flood of
/// them takes its time and never a call's.
fn securing_thread() -> Result<Handle, String> {
    static SECURING: OnceLock<Result<Handle, String>> = OnceLock::new();
    let start = || {
        poll_watchdog::unwatched_thread("securing", crate::runtime::THREAD_STACK_BYTES)
            .map_err(|e| format!("the securing thread: {e}"))
    };
    SECURING.get_or_init(start).clone()
}

#[cfg(test)]
mod tests;
