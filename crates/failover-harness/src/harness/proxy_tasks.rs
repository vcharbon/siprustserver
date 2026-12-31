//! A front proxy SUT's own tasks beside its core: the OPTIONS health probe,
//! when a scenario runs it, at its cadence, and the dead notifier, which tells each dead
//! verdict of the registry to the other alive workers, signed with the
//! workers' cluster key (ADR-0050 §3).

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;

use observe::NodeScope;
use sip_proxy::health::{DeadNotifier, HealthProbe, HealthProbeConfig};
use sip_proxy::load_observer::WorkerLoadObserver;
use sip_proxy::registry::simulated::SimulatedWorkerRegistry;
use sip_proxy::registry::WorkerRegistry;
use sip_proxy::ProxyMetrics;
use sip_txn::IdGen;
use tokio::task::JoinHandle;

use super::{FailoverHarness, ProxySut};

/// How many ports above a front proxy its first dead notifier binds; each
/// later one binds one port further, cycling within this span, so a proxy
/// restarted at the same address never meets the endpoint its predecessor
/// still holds.
const NOTICE_PORT_OFFSET: u16 = 1000;

/// The dead notifiers bound so far in this process.
static NOTIFIERS: AtomicU16 = AtomicU16::new(0);

/// The health probe's cadence in the harness: 10 s / 1.5 s, slower than
/// production's because every tick costs CPU under the paused clock. Cells pump
/// until a health transition is observed, so the slower tick changes no outcome.
/// Both values are multiples of the 100 ms advance chunk, so there is no
/// paused-clock reply race. A cell that measures the verdict's timing states
/// the production cadence ([`FailoverHarness::spawn_proxy_with_probe_cadence`]).
pub(super) const HARNESS_PROBE_CADENCE: HealthProbeConfig = HealthProbeConfig {
    interval_ms: 10_000,
    timeout_ms: 1_500,
    threshold: 2,
    ..HealthProbeConfig::DEFAULT
};

impl FailoverHarness {
    /// Like [`spawn_proxy`](Self::spawn_proxy) but with the REAL OPTIONS health
    /// probe running on `probe_addr` (ADR-0012): health and acceptance follow
    /// the workers' probe replies (ADR-0050 §3), not `set_health`, as on the
    /// production LB proxy. A freshly-rebooted worker stays `Unknown` while it
    /// answers `503` and reads `Alive` once its replication drained, so the
    /// reclaimed call's first keepalive-200 round-trips while the worker is
    /// genuinely non-`Alive` — exercising the response-path reverse-failover guard
    /// (`core/response.rs`) the code ties to the long-call-on-reboot teardown.
    pub async fn spawn_proxy_with_health_probe(
        &self,
        addr: &str,
        probe_addr: &str,
        workers: &[(&str, SocketAddr)],
    ) -> ProxySut {
        self.spawn_proxy_inner(addr, workers, Some((probe_addr, HARNESS_PROBE_CADENCE))).await
    }

    /// [`spawn_proxy_with_health_probe`](Self::spawn_proxy_with_health_probe) at
    /// `cadence`, for a cell that measures when the proxy reads a worker dead.
    pub async fn spawn_proxy_with_probe_cadence(
        &self,
        addr: &str,
        probe_addr: &str,
        workers: &[(&str, SocketAddr)],
        cadence: HealthProbeConfig,
    ) -> ProxySut {
        self.spawn_proxy_inner(addr, workers, Some((probe_addr, cadence))).await
    }

    /// The REAL health probe of a proxy over `registry`, on its own endpoint
    /// at `at`, feeding `observer`, run as `node`.
    pub(super) async fn spawn_health_probe(
        &self,
        node: &NodeScope,
        at: &str,
        cadence: HealthProbeConfig,
        registry: &SimulatedWorkerRegistry,
        observer: Arc<WorkerLoadObserver>,
        metrics: &Arc<ProxyMetrics>,
    ) -> JoinHandle<()> {
        let (probe_ep, _psock) = self.harness.bind_sut("proxy-probe", at).await;
        let registry_dyn: Arc<dyn WorkerRegistry> = Arc::new(registry.clone());
        let control = registry.control();
        let probe = HealthProbe::new(
            probe_ep,
            sip_message::CustomParser::ingress(self.proxy_limits.clone()),
            registry_dyn,
            control,
            observer,
            self.clock.clone(),
            Arc::new(IdGen::seeded(0x9809BE)),
            cadence,
        )
        .with_metrics(metrics.clone())
        .with_signing_key(b2bua_harness::cluster_key());
        tokio::spawn(node.scope(probe.run()))
    }

    /// The dead notifier of the proxy at `proxy` over `registry`, on an
    /// endpoint of its own above [`NOTICE_PORT_OFFSET`] ports up, run as `node`; the
    /// run's teardown reads what panicked of that proxy in `metrics`.
    pub(super) async fn spawn_dead_notifier(
        &self,
        node: &NodeScope,
        proxy: SocketAddr,
        registry: &SimulatedWorkerRegistry,
        metrics: &Arc<ProxyMetrics>,
    ) -> Option<JoinHandle<()>> {
        self.harness.remains.watch_proxy(proxy, metrics.clone());
        let nth = NOTIFIERS.fetch_add(1, Ordering::Relaxed) % NOTICE_PORT_OFFSET;
        let at = SocketAddr::new(proxy.ip(), proxy.port() + NOTICE_PORT_OFFSET + nth);
        let (ep, _) = self.harness.bind_sut("proxy-notice", &at.to_string()).await;
        let registry: Arc<dyn WorkerRegistry> = Arc::new(registry.clone());
        let seed = 0x0D0E_AD00 ^ u64::from(proxy.port()) ^ (u64::from(nth) << 32);
        let id_gen = Arc::new(IdGen::seeded(seed));
        let notifier = node.enter(|| {
            DeadNotifier::new(
                ep,
                sip_message::CustomParser::ingress(self.proxy_limits.clone()),
                registry,
                b2bua_harness::cluster_key(),
                id_gen,
            )
            .with_metrics(metrics)
        });
        Some(tokio::spawn(node.scope(notifier.run())))
    }
}
