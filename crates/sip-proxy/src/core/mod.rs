//! [`ProxyCore`]: the stateless proxy data path (RFC 3261 §16). No registrar
//! lives here.
//!
//! A core serves the internal face's UDP socket, and the external face's on a
//! dual-face proxy, parses each datagram once and dispatches it to request or
//! response handling. It owns the routing-policy seam ([`RoutingStrategy`]), the
//! worker registry, the INVITE-transaction memo ([`CancelBranchLru`]), the
//! [`Refusals`] that answer the requests it refuses itself, a [`Clock`], metrics
//! and the self-gate (intake-age and CPS admission). A hop thaws the received
//! message into a draft, touches only the routing headers, and freezes it to the
//! wire bytes it forwards: every untouched line is copied, never re-parsed
//! (ADR-0025). Its defaults live in [`ProxyCoreBuilder`].

mod builder;
mod connections;
#[cfg(test)]
mod crossing_tests;
#[cfg(test)]
mod departed_originator_tests;
#[cfg(test)]
mod dual_face_tests;
#[cfg(test)]
mod first_view_tests;
#[cfg(test)]
mod liveness_routing_tests;
#[cfg(test)]
mod maddr_tests;
#[cfg(test)]
mod named_worker_face_tests;
#[cfg(test)]
mod owner_rule_tests;
mod request;
mod response;
#[cfg(test)]
mod supervision_tests;
mod undelivered;
#[cfg(test)]
mod worker_ack_tests;

use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use sip_clock::Clock;
use sip_message::parser::custom::CustomParser;
use sip_message::{Bytes, SipMessage, SipParser};
use sip_net::{framing_of, parse_datagram, ParserPanicked, Recipient, UdpEndpoint, UdpPacket};
use tokio::sync::mpsc;

use crate::addr::ProxyAddr;
use crate::cancel_lru::CancelBranchLru;
use crate::face::EgressPolicy;
use crate::health::{FirstView, WorkerCapabilities};
use crate::liveness::ShardPulse;
use crate::observability::metrics::Face;
use crate::observability::{ProxyMetrics, UdpShardStats};
use crate::parse_refusals::ParseRefusals;
use crate::refusals::Refusals;
use crate::registry::WorkerRegistry;
use crate::resolver::{HostResolver, NamedForwarder, OnSent, ResolverConfig};
use crate::self_gate::{IntakeAgeRecorder, ProxySelfGate};
use crate::strategy::RoutingStrategy;
use crate::trace::ProxyTraces;
use crate::worker_signs::WorkerSigns;
pub use builder::ProxyCoreBuilder;
use connections::{OnConnection, Whose};
use request::Arrival;
use undelivered::Missed;

/// The per-peer bucket a failed send belongs in: an oversize datagram accuses
/// the message, everything else the peer or the socket.
fn peer_failure_kind(
    err: &sip_net::SendError,
) -> crate::observability::peer_failures::PeerFailureKind {
    use crate::observability::peer_failures::PeerFailureKind;
    match err.kind {
        sip_net::SendErrorKind::MessageTooLong => PeerFailureKind::MessageTooLong,
        _ => PeerFailureKind::SendFailure,
    }
}

/// Methods that create a dialog (RFC 3261) — the proxy inserts a Record-Route
/// only for these.
fn is_dialog_creating(method: &str) -> bool {
    method == "INVITE" || method == "SUBSCRIBE"
}

/// The **external face** of a dual-face (multi-homed edge) proxy: the second
/// UDP socket, bound on the caller plane, and its own advertise. Handed to
/// [`ProxyCoreBuilder::external_face`]; without it the core is single-face.
pub struct ExternalFaceParts {
    /// The external-plane socket (bound on the external VIP).
    pub endpoint: Box<dyn UdpEndpoint>,
    /// The `host:port` stamped on Via / Record-Route for external-face egress.
    pub advertised: ProxyAddr,
}

struct ExternalFace {
    endpoint: Arc<dyn UdpEndpoint>,
    advertised: ProxyAddr,
    /// Off-loop send path for DNS-named targets leaving on this face.
    named: NamedForwarder,
}

/// The dependencies of a [`ProxyCore`]. External wiring goes through
/// [`ProxyCoreBuilder`], the one place the defaults live.
pub(crate) struct ProxyCoreParts {
    pub endpoint: Box<dyn UdpEndpoint>,
    /// The address the proxy stamps on Via / Record-Route (its advertised
    /// `host:port`). Usually the endpoint's bound address.
    pub advertised: ProxyAddr,
    /// Dual-face mode: the external-plane socket + advertise. `None` →
    /// single-face.
    pub external: Option<ExternalFaceParts>,
    pub strategy: Arc<dyn RoutingStrategy>,
    pub registry: Arc<dyn WorkerRegistry>,
    pub cancel_lru: Arc<CancelBranchLru>,
    /// The answers to requests the proxy refuses itself, shared by every shard.
    pub refusals: Arc<Refusals>,
    /// The answers to datagrams the parser refused, shared by every shard.
    pub parse_refusals: Arc<ParseRefusals>,
    pub clock: Clock,
    pub metrics: Arc<ProxyMetrics>,
    pub self_gate: Arc<dyn ProxySelfGate>,
    /// Shared max-dequeue-age cell feeding the self-gate's ELU arm; the recv
    /// loop records every dequeued packet's age into it (one recorder across
    /// all shards and both faces).
    pub intake_age: IntakeAgeRecorder,
    /// Resolver for DNS-named forward targets (worker-outbound b-leg R-URIs).
    /// IP-literal traffic never touches it; see [`crate::resolver`].
    pub resolver: Arc<dyn HostResolver>,
    /// Cache TTLs / caps for the named-target resolver.
    pub resolver_cfg: ResolverConfig,
    /// Recv-shard index for this core's endpoint-stats slot (`0` for the
    /// single-socket wiring; `0..N` when the runner shards the recv path over
    /// N reuse-port sockets).
    pub shard: usize,
    /// The per-call trace tier (ADR-0026). ONE registry across every recv
    /// shard, so the active-trace cap bounds the process rather than a socket.
    pub traces: Arc<ProxyTraces>,
    /// Liveness stamps, one cell per shard; this core owns cell `shard`.
    pub pulse: Arc<ShardPulse>,
    /// The proxy's first worker view, shared with its probe.
    pub first_view: Arc<FirstView>,
    /// What reads a datagram no intake hook parsed: the process's one parser.
    pub parser: CustomParser,
    /// The workers' last advertisement the proxy answers a supervision OPTIONS
    /// with; `None` relays every OPTIONS.
    pub supervision: Option<Arc<WorkerCapabilities>>,
    /// See [`ProxyCore::run`].
    pub run: u64,
    /// See [`ProxyCoreBuilder::also_at`].
    pub also_at: Vec<ProxyAddr>,
    /// See [`ProxyCoreBuilder::beside`].
    pub beside: Vec<(SocketAddr, Arc<dyn UdpEndpoint>)>,
}

pub struct ProxyCore {
    /// The internal-face socket (single-face mode: the ONLY socket).
    endpoint: Arc<dyn UdpEndpoint>,
    /// The internal-face advertise (single-face mode: THE advertise).
    advertised: ProxyAddr,
    /// Dual-face mode: the external-plane socket/advertise.
    external: Option<ExternalFace>,
    egress: EgressPolicy,
    strategy: Arc<dyn RoutingStrategy>,
    registry: Arc<dyn WorkerRegistry>,
    /// The worker signs and own addresses over `registry` and both
    /// advertises: the signs a single-face proxy's intake shed reads too.
    signs: WorkerSigns,
    cancel_lru: Arc<CancelBranchLru>,
    refusals: Arc<Refusals>,
    parse_refusals: Arc<ParseRefusals>,
    clock: Clock,
    metrics: Arc<ProxyMetrics>,
    self_gate: Arc<dyn ProxySelfGate>,
    intake_age: IntakeAgeRecorder,
    parser: CustomParser,
    /// Off-loop send path for DNS-named targets leaving on the internal face
    /// (cache + single-flight resolve).
    named: NamedForwarder,
    shard: usize,
    pub(super) traces: Arc<ProxyTraces>,
    pulse: Arc<ShardPulse>,
    first_view: Arc<FirstView>,
    supervision: Option<Arc<WorkerCapabilities>>,
    /// Drawn as the core is built, where its outside face carries connections: a Via that
    /// names one of another run names none of this one.
    run: u64,
    /// The listeners of the other cores of this proxy, by the address peers reach each at.
    beside: Vec<(SocketAddr, Arc<dyn UdpEndpoint>)>,
    /// Where each message no connection of the outside face carried is told.
    missed: OnceLock<mpsc::UnboundedSender<Missed>>,
}

impl ProxyCore {
    pub(crate) fn new(parts: ProxyCoreParts) -> Self {
        let endpoint: Arc<dyn UdpEndpoint> = Arc::from(parts.endpoint);
        let forwarder = |endpoint: &Arc<dyn UdpEndpoint>| {
            NamedForwarder::new(
                endpoint.clone(),
                parts.resolver.clone(),
                parts.resolver_cfg,
                parts.clock.clone(),
                parts.metrics.clone(),
            )
        };
        let named = forwarder(&endpoint);
        let external = parts.external.map(|e| {
            let endpoint: Arc<dyn UdpEndpoint> = Arc::from(e.endpoint);
            let named = forwarder(&endpoint);
            ExternalFace { endpoint, advertised: e.advertised, named }
        });
        let egress =
            if external.is_some() { EgressPolicy::Crossing } else { EgressPolicy::SingleFace };
        let signs = WorkerSigns::new(
            parts.registry.clone(),
            parts.advertised.clone(),
            external.as_ref().map(|e| e.advertised.clone()),
        )
        .also_at(parts.also_at);
        Self {
            signs,
            endpoint,
            advertised: parts.advertised,
            external,
            egress,
            strategy: parts.strategy,
            registry: parts.registry,
            cancel_lru: parts.cancel_lru,
            refusals: parts.refusals,
            parse_refusals: parts.parse_refusals,
            clock: parts.clock,
            metrics: parts.metrics,
            self_gate: parts.self_gate,
            intake_age: parts.intake_age,
            parser: parts.parser,
            named,
            shard: parts.shard,
            pulse: parts.pulse,
            traces: parts.traces,
            first_view: parts.first_view,
            supervision: parts.supervision,
            run: parts.run,
            beside: parts.beside,
            missed: OnceLock::new(),
        }
    }

    /// This proxy's per-call trace registry (ADR-0026) — the seam a runner
    /// shares across recv shards and a test drives its own gate through.
    pub fn traces(&self) -> Arc<ProxyTraces> {
        self.traces.clone()
    }

    pub fn metrics(&self) -> Arc<ProxyMetrics> {
        self.metrics.clone()
    }

    pub fn advertised(&self) -> &ProxyAddr {
        &self.advertised
    }

    /// The socket of `face`; a single-face proxy has only the internal one.
    fn endpoint_of(&self, face: Face) -> &Arc<dyn UdpEndpoint> {
        match (&self.external, face) {
            (Some(ext), Face::External) => &ext.endpoint,
            _ => &self.endpoint,
        }
    }

    /// The advertise of `face`: what a Via or Record-Route entry states for a
    /// message leaving on it, or for later requests to reach the proxy there.
    pub(super) fn advertised_of(&self, face: Face) -> &ProxyAddr {
        match (&self.external, face) {
            (Some(ext), Face::External) => &ext.advertised,
            _ => &self.advertised,
        }
    }

    fn named_of(&self, face: Face) -> &NamedForwarder {
        match (&self.external, face) {
            (Some(ext), Face::External) => &ext.named,
            _ => &self.named,
        }
    }

    /// Does `host:port` name THIS core — either face's advertise? The
    /// self-identity check of a request it sent and is given back: in
    /// dual-face mode the proxy's Via/Record-Route entries legitimately carry
    /// EITHER face's advertise. Hosts compare as what they name
    /// ([`same_host`](sip_message::ip_literal::same_host)): another spelling
    /// of this proxy's address is this proxy.
    pub(super) fn is_self_addr(&self, host: &str, port: u16) -> bool {
        self.signs.is_self_addr(host, port)
    }

    /// Whether `src` is one of this proxy's own addresses: a face's bind or its
    /// IP-literal advertise. A request from there was forwarded by this proxy
    /// and came back to it. A face bound to an unspecified address with a name
    /// or NAT advertise names no source here (ADR-0056, "Residuals").
    pub(super) fn is_own_source(&self, src: SocketAddr) -> bool {
        let names = |endpoint: &Arc<dyn UdpEndpoint>, at: &ProxyAddr| {
            endpoint.local_addr() == src || at.to_socket_addr() == Some(src)
        };
        names(&self.endpoint, &self.advertised)
            || self.external.as_ref().is_some_and(|e| names(&e.endpoint, &e.advertised))
    }

    /// Pin + pre-resolve DNS-named forward targets (`PROXY_RESOLVER_PREWARM`)
    /// so their FIRST b-leg forward is a warm cache hit; pinned names are kept
    /// permanently warm by the resolver's proactive refresh. Runs off the
    /// serving path and never blocks the caller (boot must not wait on DNS).
    /// See [`crate::resolver`]. A name is a worker's dialled target, so it
    /// warms the face that request leaves on.
    pub fn prewarm_named_targets(&self, targets: Vec<ProxyAddr>) {
        self.external.as_ref().map_or(&self.named, |ext| &ext.named).prewarm(targets);
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.clock.now_ms()).unwrap_or(0)
    }

    /// [`now_ms`](Self::now_ms), signed as the per-call traces stamp it.
    fn trace_ms(&self) -> i64 {
        self.clock.now_ms().max(0)
    }

    /// Send raw bytes to a [`ProxyAddr`] target, on `face`. An IP-literal host
    /// (the fast path: registry workers and the simulated fabric are always IP
    /// literals) is sent inline; a DNS name — e.g. a `sipp-uas` pod FQDN in a
    /// worker-outbound b-leg R-URI — goes through the [`NamedForwarder`], which
    /// serves cache hits inline and resolves misses on a spawned task so the
    /// recv loop NEVER waits on DNS (see [`crate::resolver`]); `on_sent` is
    /// told the address a send to a name leaves for. A message for an authenticated peer
    /// at a name goes where that peer is, or nowhere: whoever the name leads to may be
    /// another (ADR-0087 §4). Every refusal is
    /// counted; the kind of one the socket answered inline is returned, `None`
    /// when the datagram left or a resolve sends it later.
    async fn send_to(
        &self,
        bytes: &[u8],
        target: &ProxyAddr,
        face: Face,
        on_sent: Option<OnSent>,
        whose: &Whose,
    ) -> Option<sip_net::SendErrorKind> {
        self.metrics.record_face_egress(face);
        let endpoint = self.endpoint_of(face);
        let where_it_is = || match whose {
            Whose::For(Recipient::Peer(peer)) => endpoint.address_of(&peer.name),
            _ => None,
        };
        let beside = match whose {
            Whose::For(Recipient::Peer(peer)) if face == Face::External => {
                self.open_beside(&peer.name, &peer.or_on)
            }
            _ => None,
        };
        let there = beside.map(|(_, there)| there);
        let to = there.or_else(|| target.to_socket_addr()).or_else(where_it_is);
        let endpoint = beside.map_or(endpoint, |(listener, _)| listener);
        let Some(dst) = to else {
            let named = self.named_of(face);
            return match whose {
                Whose::For(Recipient::Peer(peer)) => Some(named.refuse(bytes, &peer.name)),
                _ => named.send(bytes, target, on_sent).await,
            };
        };
        let e = whose.send(&**endpoint, bytes, dst).await.err()?;
        self.metrics.record_send_failure();
        self.metrics.record_peer_failure(&dst, self.classify_peer(target), peer_failure_kind(&e));
        if let (Whose::Back(_, peer), sip_net::SendErrorKind::NotConnected) = (whose, e.kind) {
            let elsewhere =
                Some(sip_net::Handed { to: Some(dst), peer: peer.clone(), or_on: Vec::new() });
            self.miss(Missed { message: Bytes::copy_from_slice(bytes), elsewhere });
        }
        Some(e.kind)
    }

    /// Classify a forward target internal/external for the per-peer metric: a
    /// destination that resolves to a known worker (registry) is the in-cluster
    /// data path and is pinned; everything else (a UAC/UAS, a DNS-named callee)
    /// is external and under the family's cap.
    fn classify_peer(&self, target: &ProxyAddr) -> crate::observability::peer_failures::PeerScope {
        if self.registry.lookup_by_address(target).is_some() {
            crate::observability::peer_failures::PeerScope::Internal
        } else {
            crate::observability::peer_failures::PeerScope::External
        }
    }

    /// Send an own final to `dst`, on `face`, the one its request arrived on.
    async fn send_response(&self, bytes: &[u8], dst: SocketAddr, face: Face, whose: &Whose) {
        self.metrics.record_face_egress(face);
        if let Err(e) = whose.send(&**self.endpoint_of(face), bytes, dst).await {
            self.metrics.record_send_failure();
            let target = ProxyAddr::from(dst);
            self.metrics.record_peer_failure(
                &dst,
                self.classify_peer(&target),
                peer_failure_kind(&e),
            );
        }
    }

    /// The recv loop over both faces' sockets: a datagram's face is its trust
    /// (ADR-0048); it is parsed once, a refused one answered or dropped (ADR-0054),
    /// one the parser panics on dropped and counted. The loop ends when either
    /// face's socket closes, and the runner exits for a restart. Each read spends a
    /// unit of the cooperative budget: a flood ends the poll every 128 datagrams.
    /// ADR-0057 §6.
    pub async fn run(self) {
        self.cancel_lru.ensure_sweeper(self.metrics.clone());

        let stats = {
            let metrics = self.metrics.clone();
            let endpoint = self.endpoint.clone();
            let ext_endpoint = self.external.as_ref().map(|e| e.endpoint.clone());
            let shard = self.shard;
            crate::supervise::spawn(crate::supervise::SHARD_STATS, move || {
                let (metrics, endpoint) = (metrics.clone(), endpoint.clone());
                let ext_endpoint = ext_endpoint.clone();
                async move {
                    #[expect(clippy::disallowed_methods, reason = "the sweep interval is not zero")]
                    let mut tick = tokio::time::interval(Duration::from_millis(
                        crate::cancel_lru::DEFAULT_SWEEP_INTERVAL_MS,
                    ));
                    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    loop {
                        tick.tick().await;
                        metrics.set_udp_endpoint_stats(
                            shard,
                            UdpShardStats::of_faces(&*endpoint, ext_endpoint.as_deref()),
                        );
                    }
                }
            })
        };
        let _stats_guard = AbortOnDrop(stats);

        let mut unreached = self.watch_unreached();
        loop {
            let (pkt, face) = match &self.external {
                Some(ext) => tokio::select! {
                    p = self.endpoint.recv() => (p, Face::Internal),
                    p = ext.endpoint.recv() => (p, Face::External),
                    Some(missed) = unreached.recv() => {
                        Box::pin(self.treat_missed(missed)).await;
                        continue;
                    }
                },
                None => (self.endpoint.recv().await, Face::Internal),
            };
            let Some(pkt) = pkt else { break };
            let now_ms = self.now_ms();
            self.pulse.took_packet(self.shard, now_ms);
            self.intake_age.record(now_ms.saturating_sub(pkt.arrival_ms));
            self.metrics.record_face_ingress(face);
            let is_over_connections = self.endpoint_of(face).transport().is_reliable();
            let on =
                (is_over_connections && self.external.is_some()).then(|| OnConnection::of(&pkt));
            let UdpPacket { raw, src, parsed, unreached: is_given_back, handed, .. } = pkt;
            if let Some(handed) = handed {
                if is_given_back {
                    self.miss(Missed { message: raw, elsewhere: None });
                } else {
                    Box::pin(self.write_handed(raw, *handed)).await;
                }
                self.pulse.waiting(self.shard);
                continue;
            }
            let arrival = Arrival { src, face, on: on.as_ref() };
            let framing = framing_of(is_over_connections);
            let parsed = match parsed {
                Some(parsed) => *parsed,
                None => parse_datagram(raw.clone(), |b| self.parser.parse_framed(b, framing)),
            };
            let msg = match parsed {
                Ok(Ok(msg)) => msg,
                Ok(Err(error)) => {
                    crate::refused_sample::sample(src, &error, &raw, now_ms);
                    self.refuse_unparsed(&error, arrival).await;
                    self.pulse.waiting(self.shard);
                    continue;
                }
                Err(ParserPanicked) => {
                    self.metrics.record_parse_panic();
                    self.pulse.waiting(self.shard);
                    continue;
                }
            };
            match msg {
                msg if is_given_back => self.refuse_given_back(msg, arrival).await,
                SipMessage::Request(_) => self.handle_request(msg, arrival).await,
                SipMessage::Response(resp) => self.handle_response(resp, arrival).await,
            }
            self.pulse.waiting(self.shard);
        }
    }
}

/// Abort a spawned task when dropped — ties a helper task's lifetime to the
/// owning future (surviving task aborts, not just clean loop exits).
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(test)]
mod sweeper_tests;
