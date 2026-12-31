//! The recv shards' shared routing state, and what is built over it: each
//! shard's core, the health probe with the dead notifier, and the probe
//! routes, all on ONE first worker view (ADR-0050 §3, §11).

use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use shared_loop::LoopPulse;
use sip_clock::Clock;
use sip_ids::SigningKey;
use sip_message::CustomParser;
use sip_net::UdpEndpoint;
use sip_proxy::cancel_lru::CancelBranchLru;
use sip_proxy::health::{
    DeadNotifier, FirstView, HealthProbe, HealthProbeConfig, WorkerCapabilities, WorkerReach,
};
use sip_proxy::load_observer::WorkerLoadObserver;
use sip_proxy::parse_refusals::ParseRefusals;
use sip_proxy::refusals::Refusals;
use sip_proxy::registry::control::WorkerRegistryControl;
use sip_proxy::registry::WorkerRegistry;
use sip_proxy::resolver::ResolverConfig;
use sip_proxy::self_gate::{IntakeAgeRecorder, ProxySelfGate};
use sip_proxy::{ProxyAddr, ProxyCoreBuilder, ProxyMetrics, ProxyTraces, RoutingStrategy};
use sip_txn::IdGen;

use crate::external_face::FaceMonitor;
use crate::readiness::{probes, ProbeSources, ProxyProbes};

/// What every recv shard shares. Kernel flow hashing keeps one source on one
/// shard, but a response, a CANCEL or a copy can reach another socket than
/// the request it follows, so every memo of a request is ONE instance here.
pub struct SharedRouting {
    pub advertised: ProxyAddr,
    pub strategy: Arc<dyn RoutingStrategy>,
    pub registry: Arc<dyn WorkerRegistry>,
    pub clock: Clock,
    pub id_gen: Arc<IdGen>,
    pub metrics: Arc<ProxyMetrics>,
    pub cancel_lru: Arc<CancelBranchLru>,
    pub refusals: Arc<Refusals>,
    pub parse_refusals: Arc<ParseRefusals>,
    pub self_gate: Arc<dyn ProxySelfGate>,
    pub intake_age: IntakeAgeRecorder,
    pub resolver: ResolverConfig,
    pub traces: Arc<ProxyTraces>,
    /// The proxy's first worker view, which its health probe latches.
    pub first_view: Arc<FirstView>,
    /// The last worker answer its health probe heard.
    pub reach: Arc<WorkerReach>,
    /// What the workers last advertised on a probe answer.
    pub capabilities: Arc<WorkerCapabilities>,
    /// The shards answer a supervision OPTIONS themselves (ADR-0069).
    pub local_options: bool,
    /// The process's one parser, its intake hook's too.
    pub parser: CustomParser,
}

impl SharedRouting {
    pub fn shard(&self, shard: usize) -> ProxyCoreBuilder {
        self.core(shard, self.strategy.clone())
    }

    /// The core `shard`, its calls placed by `strategy`.
    pub fn core(&self, shard: usize, strategy: Arc<dyn RoutingStrategy>) -> ProxyCoreBuilder {
        let builder = ProxyCoreBuilder::new(
            self.advertised.clone(),
            strategy,
            self.registry.clone(),
            self.id_gen.clone(),
            self.parser.clone(),
        )
        .clock(self.clock.clone())
        .metrics(self.metrics.clone())
        .cancel_lru(self.cancel_lru.clone())
        .refusals(self.refusals.clone())
        .parse_refusals(self.parse_refusals.clone())
        .self_gate(self.self_gate.clone())
        .intake_age(self.intake_age.clone())
        .resolver_config(self.resolver)
        .traces(self.traces.clone())
        .first_view(self.first_view.clone())
        .shard(shard);
        if self.local_options {
            builder.supervision(self.capabilities.clone())
        } else {
            builder
        }
    }

    /// The OPTIONS health probe over the worker pool on `endpoint`, writing
    /// health through `control` and load payloads into `observer`; it latches
    /// the first view the shards and the probe routes read, stamps the reach
    /// the fitness reads, and keeps the advertisement the shards' supervision
    /// answer states. Its misses are counted per peer
    /// (`sip_proxy_peer_failures_total`).
    pub fn health_probe(
        &self,
        endpoint: Box<dyn UdpEndpoint>,
        control: Arc<dyn WorkerRegistryControl>,
        observer: Arc<WorkerLoadObserver>,
        config: HealthProbeConfig,
    ) -> HealthProbe {
        HealthProbe::new(
            endpoint,
            self.parser.clone(),
            self.registry.clone(),
            control,
            observer,
            self.clock.clone(),
            self.id_gen.clone(),
            config,
        )
        .with_metrics(self.metrics.clone())
        .with_first_view(self.first_view.clone())
        .with_reach(self.reach.clone())
        .with_capabilities(self.capabilities.clone())
    }

    /// `probe` and the dead notifier on `notice` (ADR-0050 §3), signing with
    /// `key` the notices and every OPTIONS both send, run until either ends.
    /// With no key no dead verdict is told, the backups take a dead worker's
    /// calls over on the next message that reaches them, and the probes wait
    /// their turn at a worker behind its queued work.
    pub fn health(
        &self,
        probe: HealthProbe,
        notice: Box<dyn UdpEndpoint>,
        key: Option<SigningKey>,
    ) -> impl std::future::Future<Output = ()> + Send + 'static {
        let (parser, registry, id_gen) =
            (self.parser.clone(), self.registry.clone(), self.id_gen.clone());
        let probe = match &key {
            Some(key) => probe.with_signing_key(key.clone()),
            None => probe,
        };
        let notifier = key.map(|key| {
            DeadNotifier::new(notice, parser, registry, key, id_gen).with_metrics(&self.metrics)
        });
        if notifier.is_none() {
            tracing::warn!(
                "PROXY_CLUSTER_KEY unset: no dead verdict is told to the workers, and no probe rides a worker's keepalive lane"
            );
        }
        shared_loop::run(async move {
            match notifier {
                Some(notifier) => tokio::select! {
                    () = probe.run() => {}
                    () = notifier.run() => {}
                },
                None => probe.run().await,
            }
        })
    }

    /// The probe routes, read from the shards' `pulses`, the first view, the
    /// reach and `external_face`; a shard stalled past `stall_ms` fails them
    /// all, `draining` fails `/readyz`, an unusable external face fails
    /// `/readyz` and `/fitz`, and no worker answer within `isolation_window`
    /// fails `/fitz`.
    pub fn probes(
        &self,
        pulses: Vec<Arc<LoopPulse>>,
        draining: Arc<AtomicBool>,
        stall_ms: u64,
        external_face: Option<Arc<FaceMonitor>>,
        isolation_window: Duration,
    ) -> ProxyProbes {
        probes(ProbeSources {
            draining,
            pulses,
            stall_ms,
            registry: self.registry.clone(),
            first_view: self.first_view.clone(),
            external_face,
            reach: self.reach.clone(),
            isolation_window,
        })
    }
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod turn_panics_tests;
