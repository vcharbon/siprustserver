//! What varies between the b2bua spawns the harnesses share.

use std::net::SocketAddr;
use std::sync::Arc;

use b2bua::cdr::CdrWriter;
use b2bua::config::Front;
use b2bua::decision::CallDecisionEngine;
use b2bua::limiter::CallLimiter;
use b2bua::store::StoreFaults;
use b2bua::wire_faults::WireFaults;
use b2bua::ReplicationSetup;
use sip_clock::Clock;
use sip_txn::IdGen;

/// Everything that varies between a single-SUT and a replicated b2bua spawn.
/// The caller binds its own endpoint and passes it (plus these params) to
/// [`spawn_b2bua_core`](crate::spawn_b2bua_core).
pub struct B2buaSpawnParams {
    /// `self_ordinal` (e.g. "w0" single-SUT, the worker ordinal in a cluster).
    pub ordinal: String,
    /// The worker's identity, one boot of its ordinal (ADR-0055 §6). Empty:
    /// it states none.
    pub identity: String,
    /// This worker's SIP wire address (drives `sip_local_ip`/`sip_local_port`).
    pub sip_addr: SocketAddr,
    pub decision: Arc<dyn CallDecisionEngine>,
    pub limiter: Arc<dyn CallLimiter>,
    /// Callflow services to register (ADR-0016). Empty for the plain path.
    pub services: Vec<b2bua::rules::ServiceDef>,
    /// The worker's deployment mode: standalone, or behind the proxy.
    pub front: Front,
    /// Already-built replication setup (`None` → non-replicating). The caller
    /// constructs this — keeping repl-net/topology deps out of this crate.
    pub replication: Option<ReplicationSetup>,
    pub clock: Clock,
    pub id_gen: Arc<IdGen>,
    /// CDR writer handed to the deps (the caller keeps its own handle to
    /// snapshot what it wrote).
    pub cdr: Arc<dyn CdrWriter>,
    /// Worker-side overload signal to inject. `None` → the core mints a fresh
    /// [`OverloadSignal::live`](b2bua::overload::OverloadSignal::live). A
    /// `start_paused` test passes one built over the `simulated()`
    /// sampler (retaining its control) so it can drive a known ELU THROUGH the
    /// running 100 ms sampler task into the published `X-Overload` header.
    pub overload: Option<b2bua::overload::OverloadSignal>,
    /// Host-injected generic async-HTTP capability for a service's
    /// `RuleAction::ServiceHttpRequest` (ADR-0016 seam). `None` → a service
    /// firing the effect gets an `outcome:"error"` re-entry. A test builds one
    /// over `SimulatedHttpNetwork` (mirroring the limiter injection) to
    /// round-trip a binary adaptation body.
    pub adaptation_http: Option<b2bua::AdaptationHttpPort>,
    /// Compose-time built-in-machine selection (ADR-0016 opt-out seam).
    /// `Default` = every built-in included. A downstream that
    /// owns REFER via its own transfer machine passes
    /// `ComposeOptions::default().without_core_refer_transfer()`.
    pub compose: b2bua::rules::ComposeOptions,
    /// The router's live-path store-fault probe (ADR-0023). `None` → no faults.
    pub store_faults: Option<StoreFaults>,
    /// Wire-fault handle (`b2bua::wire_faults`). `None` → compliant emission.
    pub wire_faults: Option<WireFaults>,
    /// Turn-point seam (`b2bua::turn_probe`, ADR-0055 §13). `None` → no probe.
    pub turn_probe: Option<b2bua::TurnProbes>,
    /// Memory admission gate (ADR-0037). `None` → the core builds one over the
    /// real process. A test passes one over a simulated
    /// [`SystemProbe`](b2bua::capacity::SystemProbe) to drive the RSS bounds.
    pub capacity: Option<b2bua::capacity::CapacityGate>,
    /// The deferred backlog's ceilings ([`B2buaDeps::deferred_ceilings`](b2bua::B2buaDeps::deferred_ceilings)).
    /// `None` → the worker's own.
    pub deferred_ceilings: Option<sip_txn::DeferredBound>,
    /// The node the worker serves ([`observe::NodeScope`]): what its log lines
    /// and per-call trace facts name in a failure dump. `None` → `ordinal`.
    pub node: Option<String>,
    /// The config generations the worker holds
    /// ([`B2buaDeps::generations`](b2bua::B2buaDeps::generations)). `None` →
    /// no call is pinned.
    pub generations: Option<Arc<dyn b2bua::generation_source::ConfigGenerationSource>>,
    /// The sink of the rewrite point's notes
    /// ([`B2buaDeps::rewrite_notes`](b2bua::B2buaDeps::rewrite_notes)). `None`
    /// → dropped.
    pub rewrite_notes: Option<b2bua::RewriteNotes>,
    /// The counters the worker counts in. `None` → its own.
    pub metrics: Option<b2bua::metrics::B2buaMetrics>,
}

impl B2buaSpawnParams {
    /// The same worker under `replication`.
    pub(crate) fn again(&self, replication: ReplicationSetup) -> Self {
        Self {
            ordinal: self.ordinal.clone(),
            identity: self.identity.clone(),
            sip_addr: self.sip_addr,
            decision: self.decision.clone(),
            limiter: self.limiter.clone(),
            services: self.services.clone(),
            front: self.front.clone(),
            replication: Some(replication),
            clock: self.clock.clone(),
            id_gen: self.id_gen.clone(),
            cdr: self.cdr.clone(),
            overload: self.overload.clone(),
            adaptation_http: self.adaptation_http.clone(),
            compose: self.compose.clone(),
            store_faults: self.store_faults.clone(),
            wire_faults: self.wire_faults.clone(),
            turn_probe: self.turn_probe.clone(),
            capacity: self.capacity.clone(),
            deferred_ceilings: self.deferred_ceilings,
            node: self.node.clone(),
            generations: self.generations.clone(),
            rewrite_notes: self.rewrite_notes.clone(),
            metrics: self.metrics.clone(),
        }
    }
}

/// The key every harness worker and front proxy shares (ADR-0055 §12,
/// ADR-0050 §3).
pub fn cluster_key() -> sip_ids::SigningKey {
    #[expect(clippy::expect_used, reason = "a fixed 32-byte key")]
    sip_ids::SigningKey::new(b"harness-cluster-key-000000000000").expect("a 32-byte key")
}
