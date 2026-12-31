//! The health sampler: every 2 s it publishes the recv shards' stall gauge,
//! the external face gauge, the worker-health, per-worker state and acceptance
//! gauges and the
//! discovery's own health, so an empty or unprobed pool, an unusable external
//! face and the reason for each are observable in Prometheus, not only
//! through readiness. A shard's stall and its recovery are logged once.

use std::sync::Arc;
use std::time::Duration;

use shared_loop::LoopPulse;
use sip_proxy::observability::ProxyMetrics;
use sip_proxy::registry::{WorkerHealth, WorkerRegistry};
use topology::K8sMembership;

use crate::external_face::FaceMonitor;

pub struct HealthSampler {
    pub registry: Arc<dyn WorkerRegistry>,
    /// The EndpointSlice watch, `None` for a fixed pool.
    pub discovery: Option<Arc<K8sMembership>>,
    pub metrics: Arc<ProxyMetrics>,
    /// Of each recv shard, in order.
    pub pulses: Vec<Arc<LoopPulse>>,
    pub stall_ms: u64,
    /// The external face `/readyz` requires, `None` for none.
    pub external_face: Option<Arc<FaceMonitor>>,
}

const PERIOD: Duration = Duration::from_secs(2);

impl HealthSampler {
    /// Spawn the sampling loop; it runs for the life of the process, a run
    /// that panics restarted and counted ([`sip_proxy::supervise`]).
    pub fn spawn(self) -> tokio::task::JoinHandle<()> {
        let sampler = Arc::new(self);
        sip_proxy::supervise::spawn(sip_proxy::supervise::HEALTH_SAMPLER, move || {
            let sampler = sampler.clone();
            async move {
                #[expect(clippy::disallowed_methods, reason = "PERIOD is not zero")]
                let mut ticker = tokio::time::interval(PERIOD);
                let mut stalled_before: Vec<usize> = Vec::new();
                loop {
                    ticker.tick().await;
                    stalled_before = sampler.sample(stalled_before);
                    sampler.sample_face();
                }
            }
        })
    }

    /// One sample; `stalled_before` is the previous sample's stalled shards,
    /// and the current ones are returned.
    fn sample(&self, stalled_before: Vec<usize>) -> Vec<usize> {
        let m = &self.metrics;
        let threshold = Duration::from_millis(self.stall_ms);
        let is_stalled =
            |shard: &usize| self.pulses.get(*shard).is_some_and(|p| p.stalled(threshold));
        let stalled: Vec<_> = (0..self.pulses.len()).filter(is_stalled).collect();
        m.set_recv_shards_stalled(stalled.len() as u64);
        if stalled != stalled_before {
            if stalled.is_empty() {
                tracing::info!(shards = ?stalled_before, "recv shards turning again");
            } else {
                tracing::error!(
                    shards = ?stalled,
                    threshold_ms = self.stall_ms,
                    "recv shard(s) stalled on one packet — /healthz and /readyz fail"
                );
            }
        }
        let (mut alive, mut slow, mut unknown, mut dead, mut accepting) = (0, 0, 0, 0, 0);
        let workers = self.registry.snapshot();
        for w in &workers {
            match w.health {
                WorkerHealth::Alive => alive += 1,
                WorkerHealth::Slow => slow += 1,
                WorkerHealth::Unknown => unknown += 1,
                WorkerHealth::Dead => dead += 1,
            }
            accepting += u64::from(w.accepts_new_calls());
        }
        m.set_worker_health_counts(alive, slow, unknown, dead);
        m.set_worker_states(workers.iter().map(|w| (w.id.as_str(), w.health)));
        m.set_worker_acceptance_counts(accepting, alive - accepting);
        m.set_routing_on_answers(self.registry.routes_on_answers());
        match self.discovery.as_ref().map(|watch| watch.watch_health()) {
            Some(h) => m.set_discovery(h.client_failing || h.ended, h.broken_since_unix_ms),
            None => m.set_discovery(false, None),
        }
        stalled
    }

    /// Publishes whether the external face is usable; with no face required
    /// it is usable. The monitor logs each change.
    fn sample_face(&self) {
        let usable = self.external_face.as_ref().is_none_or(|monitor| monitor.usable());
        self.metrics.set_external_face_usable(usable);
    }
}
