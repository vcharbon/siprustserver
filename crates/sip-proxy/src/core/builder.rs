//! [`ProxyCoreBuilder`] — the one place the defaults of a [`ProxyCore`] live.

use std::net::SocketAddr;
use std::sync::Arc;

use sip_clock::Clock;
use sip_message::CustomParser;
use sip_net::UdpEndpoint;
use sip_txn::IdGen;

use crate::addr::ProxyAddr;
use crate::cancel_lru::CancelBranchLru;
use crate::health::{FirstView, WorkerCapabilities};
use crate::liveness::ShardPulse;
use crate::observability::ProxyMetrics;
use crate::parse_refusals::ParseRefusals;
use crate::refusals::Refusals;
use crate::registry::linked::LinkedRegistry;
use crate::registry::WorkerRegistry;
use crate::resolver::{HostResolver, ResolverConfig, SystemResolver};
use crate::self_gate::{AlwaysAdmitGate, IntakeAgeRecorder, ProxySelfGate};
use crate::strategies::IsLinked;
use crate::strategy::RoutingStrategy;
use crate::trace::ProxyTraces;

use super::{ExternalFaceParts, ProxyCore, ProxyCoreParts};

/// The builder of a [`ProxyCore`]. A part left unset takes its default: one
/// face, shard 0, the system clock, an always-admit self-gate, fresh metrics,
/// a private memo, refusals, intake-age recorder and pulse, the system
/// resolver with [`ResolverConfig::default`], environment-read traces, and a
/// first view already given.
pub struct ProxyCoreBuilder {
    advertised: ProxyAddr,
    external: Option<ExternalFaceParts>,
    strategy: Arc<dyn RoutingStrategy>,
    registry: Arc<dyn WorkerRegistry>,
    cancel_lru: Option<Arc<CancelBranchLru>>,
    id_gen: Arc<IdGen>,
    refusals: Option<Arc<Refusals>>,
    parse_refusals: Option<Arc<ParseRefusals>>,
    clock: Option<Clock>,
    metrics: Option<Arc<ProxyMetrics>>,
    self_gate: Option<Arc<dyn ProxySelfGate>>,
    intake_age: Option<IntakeAgeRecorder>,
    resolver: Option<Arc<dyn HostResolver>>,
    resolver_cfg: Option<ResolverConfig>,
    shard: usize,
    traces: Option<Arc<ProxyTraces>>,
    pulse: Option<Arc<ShardPulse>>,
    first_view: Option<Arc<FirstView>>,
    parser: CustomParser,
    supervision: Option<Arc<WorkerCapabilities>>,
    also_at: Vec<ProxyAddr>,
    beside: Vec<(SocketAddr, Arc<dyn UdpEndpoint>)>,
}

impl ProxyCoreBuilder {
    /// The builder of a core advertising `advertised`, routing by `strategy`
    /// over `registry`; `id_gen` keys the default [`Refusals`]' To-tag secret.
    /// `parser` reads a datagram no intake hook parsed: the process's ingress
    /// parser, the one its hook holds.
    pub fn new(
        advertised: ProxyAddr,
        strategy: Arc<dyn RoutingStrategy>,
        registry: Arc<dyn WorkerRegistry>,
        id_gen: Arc<IdGen>,
        parser: CustomParser,
    ) -> Self {
        Self {
            advertised,
            external: None,
            strategy,
            registry,
            cancel_lru: None,
            id_gen,
            refusals: None,
            parse_refusals: None,
            clock: None,
            metrics: None,
            self_gate: None,
            intake_age: None,
            resolver: None,
            resolver_cfg: None,
            shard: 0,
            traces: None,
            pulse: None,
            first_view: None,
            parser,
            supervision: None,
            also_at: Vec::new(),
            beside: Vec::new(),
        }
    }

    /// [`new`](Self::new) for this crate's unit tests: identifiers drawn
    /// deterministically.
    #[cfg(test)]
    pub(crate) fn for_test(
        advertised: ProxyAddr,
        strategy: Arc<dyn RoutingStrategy>,
        registry: Arc<dyn WorkerRegistry>,
    ) -> Self {
        Self::new(
            advertised,
            strategy,
            registry,
            Arc::new(IdGen::seeded(0xC0FFEE)),
            CustomParser::new(),
        )
    }

    /// The clock a packet's intake age is read on: the one its endpoint stamps
    /// arrivals on (`BindUdpOpts::clock`).
    pub fn clock(mut self, clock: Clock) -> Self {
        self.clock = Some(clock);
        self
    }
    /// Enable **dual-face mode**: a second socket on the external (caller)
    /// plane with its own advertise; a message crosses between the faces
    /// (`crate::face`). Absent → single-face.
    pub fn external_face(mut self, parts: ExternalFaceParts) -> Self {
        self.external = Some(parts);
        self
    }
    /// This core reaches the workers on links, `is_linked` telling which are open: a worker
    /// that stops on purpose keeps its dialogs for as long as its own is.
    pub fn linked_by(mut self, is_linked: IsLinked) -> Self {
        let inner = self.registry;
        self.registry = Arc::new(LinkedRegistry { inner, is_linked });
        self
    }
    /// The answers to refused requests. Pass ONE to every recv shard so a copy
    /// arriving on another socket draws the same answer; the default is a
    /// private one, its secret drawn from the builder's generator. Proxies that an address
    /// moves between key theirs alike ([`own_final_tagger`](crate::security::own_final_tag)):
    /// each then absorbs the ACK of a refusal the other sent.
    pub fn refusals(mut self, refusals: Arc<Refusals>) -> Self {
        self.refusals = Some(refusals);
        self
    }
    /// The answers to datagrams the parser refused. Pass ONE to every recv
    /// shard so the cap on their 400s bounds the process; the default is a
    /// private one, its secret drawn from the builder's generator.
    pub fn parse_refusals(mut self, parse_refusals: Arc<ParseRefusals>) -> Self {
        self.parse_refusals = Some(parse_refusals);
        self
    }
    pub fn metrics(mut self, metrics: Arc<ProxyMetrics>) -> Self {
        self.metrics = Some(metrics);
        self
    }
    pub fn self_gate(mut self, gate: Arc<dyn ProxySelfGate>) -> Self {
        self.self_gate = Some(gate);
        self
    }
    /// The shared max-dequeue-age recorder feeding the self-gate's ELU arm.
    /// Pass ONE clone to every recv-shard core so the window max spans the
    /// whole intake; defaults to a private (unread) recorder.
    pub fn intake_age(mut self, recorder: IntakeAgeRecorder) -> Self {
        self.intake_age = Some(recorder);
        self
    }
    pub fn cancel_lru(mut self, lru: Arc<CancelBranchLru>) -> Self {
        self.cancel_lru = Some(lru);
        self
    }
    pub fn resolver(mut self, resolver: Arc<dyn HostResolver>) -> Self {
        self.resolver = Some(resolver);
        self
    }
    /// The named-target resolver's cache TTLs and caps; the default is
    /// [`ResolverConfig::default`].
    pub fn resolver_config(mut self, cfg: ResolverConfig) -> Self {
        self.resolver_cfg = Some(cfg);
        self
    }
    /// Recv-shard index (the endpoint-stats slot). Defaults to 0; the sharded
    /// runner numbers its cores 0..N.
    pub fn shard(mut self, shard: usize) -> Self {
        self.shard = shard;
        self
    }
    /// The per-call trace registry (ADR-0026). Pass ONE clone to every recv
    /// shard so the active-trace cap bounds the process; the default is an
    /// environment-read registry, inert without an OTLP endpoint.
    pub fn traces(mut self, traces: Arc<ProxyTraces>) -> Self {
        self.traces = Some(traces);
        self
    }
    /// The liveness stamps ([`ShardPulse`]) — ONE across every recv shard,
    /// sized to the shard count, read by the runner's readiness gate. The
    /// default is a private one nobody reads.
    pub fn pulse(mut self, pulse: Arc<ShardPulse>) -> Self {
        self.pulse = Some(pulse);
        self
    }
    /// The proxy's first worker view, latched by its
    /// [`HealthProbe`](crate::health::HealthProbe) — ONE across every recv
    /// shard. Before it, a request with no target is dropped unanswered. The
    /// default is a view already given, for a core whose worker health its
    /// wiring sets.
    pub fn first_view(mut self, view: Arc<FirstView>) -> Self {
        self.first_view = Some(view);
        self
    }
    /// Answer a supervision OPTIONS here, stating `capabilities`, the
    /// workers' last advertisement its [`HealthProbe`](crate::health::HealthProbe)
    /// writes (ADR-0069). The default relays every OPTIONS.
    pub fn supervision(mut self, capabilities: Arc<WorkerCapabilities>) -> Self {
        self.supervision = Some(capabilities);
        self
    }
    /// The addresses peers reach this proxy at through another core: a Route that names one
    /// is this proxy's own (RFC 3261 §16.4), whichever its request came by.
    pub fn also_at(mut self, addresses: Vec<ProxyAddr>) -> Self {
        self.also_at = addresses;
        self
    }
    /// The listeners of the other cores of this proxy, by the address the workers know each
    /// by. A request for an authenticated peer that has no connection to this core's goes on
    /// the one it has to another, where the worker says the two are one door.
    pub fn beside(mut self, listeners: Vec<(SocketAddr, Arc<dyn UdpEndpoint>)>) -> Self {
        self.beside = listeners;
        self
    }
    pub fn build(self, endpoint: Box<dyn UdpEndpoint>) -> ProxyCore {
        let clock = self.clock.unwrap_or_else(Clock::system);
        let traces = self.traces.unwrap_or_else(|| Arc::new(ProxyTraces::from_env(clock.now_ms())));
        let refusals = self.refusals.unwrap_or_else(|| Arc::new(Refusals::new(&self.id_gen)));
        let parse_refusals =
            self.parse_refusals.unwrap_or_else(|| Arc::new(ParseRefusals::new(&self.id_gen)));
        let carries = |face: &ExternalFaceParts| face.endpoint.transport().is_reliable();
        let run = if self.external.as_ref().is_some_and(carries) { self.id_gen.draw() } else { 0 };
        ProxyCore::new(ProxyCoreParts {
            endpoint,
            advertised: self.advertised,
            external: self.external,
            strategy: self.strategy,
            registry: self.registry,
            cancel_lru: self
                .cancel_lru
                .unwrap_or_else(|| Arc::new(CancelBranchLru::with_clock(clock.clone()))),
            refusals,
            parse_refusals,
            clock,
            metrics: self.metrics.unwrap_or_else(|| Arc::new(ProxyMetrics::new())),
            self_gate: self.self_gate.unwrap_or_else(|| Arc::new(AlwaysAdmitGate)),
            intake_age: self.intake_age.unwrap_or_default(),
            resolver: self.resolver.unwrap_or_else(|| Arc::new(SystemResolver)),
            resolver_cfg: self.resolver_cfg.unwrap_or_default(),
            shard: self.shard,
            traces,
            pulse: self.pulse.unwrap_or_else(|| Arc::new(ShardPulse::new(self.shard + 1))),
            first_view: self.first_view.unwrap_or_else(FirstView::given),
            parser: self.parser,
            supervision: self.supervision,
            run,
            also_at: self.also_at,
            beside: self.beside,
        })
    }
}
