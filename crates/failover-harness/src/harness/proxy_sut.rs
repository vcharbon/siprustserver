//! The proxy SUT — a real LoadBalancer over a SimulatedWorkerRegistry — and
//! the registry handle a scenario drives it through.

use std::net::SocketAddr;
use std::sync::Arc;

use observe::NodeScope;
use sip_proxy::registry::simulated::SimulatedWorkerRegistry;
use sip_proxy::registry::{Acceptance, WorkerHealth, WorkerRegistry};
use sip_proxy::strategies::rendezvous::{rendezvous_select, RendezvousCandidate};
use sip_proxy::{ProxyAddr, ProxyMetrics};
use tokio::task::JoinHandle;

use crate::views::ViewLedger;

/// A running load-balancing proxy SUT + its driver-side registry handle, so the
/// scenario can flip a worker's health (dead on crash, alive+ready on recovery).
pub struct ProxySut {
    pub(super) addr: SocketAddr,
    /// Dual-face mode: the external (caller-plane) face's address. `None` for
    /// the classic single-face proxy.
    pub(super) ext_addr: Option<SocketAddr>,
    pub(super) registry: SimulatedWorkerRegistry,
    /// Reads the registry around every change the scenario drives into it.
    pub(super) views: Arc<ViewLedger>,
    pub(super) metrics: Arc<ProxyMetrics>,
    pub(super) task: JoinHandle<()>,
    /// The real OPTIONS health-probe loop (ADR-0012). `Some` when the proxy was
    /// stood up via [`FailoverHarness::spawn_proxy_with_health_probe`]: health
    /// and acceptance are then driven by actual probe replies (ADR-0050 §3)
    /// instead of `set_health`, so a rebooted worker's Unknown→Alive lifecycle
    /// — the state the response-path reverse-failover branches on — is
    /// exercised for real. Aborted on drop.
    ///
    /// [`FailoverHarness::spawn_proxy_with_health_probe`]: super::FailoverHarness::spawn_proxy_with_health_probe
    pub(super) probe_task: Option<JoinHandle<()>>,
    /// The dead notifier (ADR-0050 §3): each dead verdict of the registry, a
    /// health write's or an endpoint flip's, is told to the other alive
    /// workers; `None` for a proxy that tells none. Aborted on drop.
    pub(super) notices: Option<JoinHandle<()>>,
    /// The node the proxy serves: its tasks run under it, and every registry
    /// change the scenario drives is lined as it.
    pub(super) node: NodeScope,
    /// What it holds connections with, where it does.
    pub(super) connections: Option<super::connections::OutsideFaces>,
}

impl ProxySut {
    /// The proxy's listen address (alice/bob send through it). In dual-face
    /// mode this is the INTERNAL face (the workers' outbound proxy target).
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Dual-face mode: the EXTERNAL face's address — what callers dial
    /// `through(..)`. Panics on a single-face proxy (a test asking for the
    /// external face of a single-face proxy is a topology bug).
    pub fn ext_addr(&self) -> SocketAddr {
        self.ext_addr.expect("ext_addr on a single-face proxy — spawn with spawn_proxy_dual")
    }

    /// The proxy's metrics.
    pub fn metrics(&self) -> &Arc<ProxyMetrics> {
        &self.metrics
    }

    /// From now on tell no dead verdict, as a proxy with no cluster key: a
    /// dead worker's calls are taken over only by a message that reaches
    /// their backup (the reactive path, ADR-0047 D1).
    pub fn tell_no_dead_verdict(&mut self) {
        if let Some(n) = self.notices.take() {
            n.abort();
        }
    }

    /// Drive one `change` into the registry, as the proxy's node, read by the
    /// views ledger just before and just after.
    fn drive(&self, change: impl FnOnce(&SimulatedWorkerRegistry)) {
        self.views.read_proxies();
        self.node.enter(|| change(&self.registry));
        self.views.read_proxies();
    }

    /// Mark a worker's health (e.g. `Dead` on crash, `Alive` on recovery).
    pub fn set_health(&self, ordinal: &str, health: WorkerHealth) {
        self.drive(|r| r.set_health(ordinal, health));
    }

    /// Mark a worker's acceptance of new calls (e.g. `Refuse` on a drain).
    pub fn set_acceptance(&self, ordinal: &str, acceptance: Acceptance) {
        self.drive(|r| r.set_acceptance(ordinal, acceptance));
    }

    /// Show this proxy a worker's endpoint conditions: for a proxy beside the
    /// one the harness's membership verbs drive, which read the same slice.
    pub fn set_endpoint_conditions(&self, ordinal: &str, ready: bool, terminating: bool) {
        self.drive(|r| r.set_conditions(ordinal, ready, terminating));
    }

    /// The proxy's CURRENT acceptance view of a worker.
    pub fn acceptance(&self, ordinal: &str) -> Option<Acceptance> {
        self.registry.resolve(ordinal).map(|w| w.acceptance)
    }

    /// Re-learn a worker's address — the proxy's k8s-EndpointSlice path. On reboot
    /// a pod returns at a NEW IP, and in-dialog routing only follows it once the
    /// registry resolves the worker ordinal (carried in the signed Record-Route
    /// cookie) to the new address. Without this, a cookie-routed in-dialog request
    /// — e.g. the 200 coming back for the rebooted worker's own keepalive OPTIONS —
    /// would target the dead address and be lost.
    pub fn set_address(&self, ordinal: &str, addr: SocketAddr) {
        let addr = ProxyAddr::new(addr.ip().to_string(), addr.port());
        self.drive(|r| r.set_address(ordinal, addr));
    }

    /// Publish `ordinal` at `addr` in the proxy's membership, health `Unknown`
    /// — a freshly observed endpoint the probe has not judged yet. Use
    /// [`set_health`](Self::set_health) to state a judged health.
    pub fn add_worker(&self, ordinal: &str, addr: SocketAddr) {
        let entry = sip_proxy::registry::WorkerEntry {
            health: WorkerHealth::Unknown,
            ..sip_proxy::registry::WorkerEntry::alive(
                ordinal,
                ProxyAddr::new(addr.ip().to_string(), addr.port()),
            )
        };
        self.drive(|r| r.add(entry));
    }

    /// The health the proxy holds for the worker bound at `addr`, an address
    /// that left the set included (`Dead` for Timer H after a departure; `None`
    /// once its window closed or for an address the pool never served).
    pub fn health_at(&self, addr: SocketAddr) -> Option<WorkerHealth> {
        self.registry
            .lookup_by_address(&ProxyAddr::new(addr.ip().to_string(), addr.port()))
            .map(|w| w.health)
    }

    /// The proxy's CURRENT health view of a worker (as the registry holds it).
    /// When a health probe is running this reflects real probe replies; callers
    /// poll it to wait for a rebooted worker to be re-confirmed `Alive` by the
    /// probe (rather than asserting it via `set_health`).
    pub fn health(&self, ordinal: &str) -> Option<WorkerHealth> {
        self.registry.resolve(ordinal).map(|w| w.health)
    }

    /// The health the proxy's probe holds for a worker, routed or not.
    pub fn probed_health(&self, ordinal: &str) -> Option<WorkerHealth> {
        self.registry.probed().into_iter().find(|w| w.id == ordinal).map(|w| w.health)
    }

    /// The `(primary, backup)` the proxy places a new call with `call_id` on
    /// under its current view: rendezvous hashing over the workers that take
    /// new calls, then for the backup over the other alive ones, else over
    /// the other ordinals the proxy knows and does not read alive (ADR-0055
    /// §8). `None` when no worker takes it.
    pub fn placement_of(&self, call_id: &str) -> Option<(String, String)> {
        let snapshot = self.registry.snapshot();
        let accepting: Vec<Key> =
            snapshot.iter().filter(|w| w.accepts_new_calls()).map(|w| Key(w.id.clone())).collect();
        let primary = rendezvous_select(call_id, &accepting)?.0.clone();
        let others = snapshot.iter().filter(|w| w.id != primary);
        let alive: Vec<Key> =
            others.clone().filter(|w| w.is_alive()).map(|w| Key(w.id.clone())).collect();
        let backup = match rendezvous_select(call_id, &alive) {
            Some(k) => k.0.clone(),
            None => {
                let away: Vec<Key> = others
                    .map(|w| w.id.clone())
                    .chain(self.registry.away_ordinals())
                    .filter(|id| *id != primary)
                    .map(Key)
                    .collect();
                rendezvous_select(call_id, &away).map(|k| k.0.clone()).unwrap_or_default()
            }
        };
        Some((primary, backup))
    }
}

/// A worker ordinal as a rendezvous candidate.
struct Key(String);

impl RendezvousCandidate for Key {
    fn id(&self) -> &str {
        &self.0
    }
}

impl Drop for ProxySut {
    fn drop(&mut self) {
        self.task.abort();
        if let Some(n) = self.notices.take() {
            n.abort();
        }
        if let Some(p) = self.probe_task.take() {
            p.abort();
        }
    }
}
