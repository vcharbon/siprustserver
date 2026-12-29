//! `ComposedWorkerRegistry`, the production [`WorkerRegistry`]: a `WorkerSet`
//! (the shared `topology::Membership` and a health projection) driven by a live
//! membership source through the shared `topology::follow_membership` self-heal
//! loop, run as the proxy's supervised task `registry_membership`.
//!
//! In production the source is the `topology::K8sMembership` EndpointSlice
//! informer (ADR-0011 X7, ADR-0012 D4): a worker reboot or scale reaches the
//! registry through the watch. Every wakeup (a delta, a `Lagged` overflow or the
//! periodic tick) recomposes the projection from the authoritative snapshot, so a
//! missed delta self-heals (ADR-0012 D1/D2). Health is the OPTIONS probe's,
//! written through [`control`](ComposedWorkerRegistry::control) into the
//! annotation overlay.

use std::sync::Arc;
use std::time::Duration;

use sip_clock::Clock;
use topology::Membership;

use crate::addr::ProxyAddr;

use super::control::{WorkerRegistryControl, WorkerSetControl};
use super::projection::WorkerSet;
use super::{WorkerEntry, WorkerRegistry};

/// Cadence of the belt-and-suspenders snapshot reconcile (ADR-0012 D2/D4): any
/// missed delta self-heals; an unchanged set is a no-op.
const RECONCILE_PERIOD: Duration = Duration::from_secs(5);

/// A worker registry composed from a live [`Membership`] source. The background
/// membership loop is aborted on drop.
pub struct ComposedWorkerRegistry {
    set: Arc<WorkerSet>,
    task: tokio::task::JoinHandle<()>,
}

impl ComposedWorkerRegistry {
    /// Build over `membership` with a fresh, empty health overlay, recompose
    /// the projection under a subscription taken first, so the registry is
    /// current the moment it is handed out, then spawn the follower of that
    /// subscription. A run of the follower that panics is restarted and
    /// counted; the restarted run subscribes and recomposes before it follows.
    /// `sip_port` is the cluster-wide SIP port appended to each peer's Pod IP
    /// (membership is port-agnostic).
    pub fn spawn(membership: Arc<dyn Membership>, sip_port: u16, clock: Clock) -> Self {
        let set = Arc::new(WorkerSet::new(membership.clone(), sip_port, clock));
        let mut boot = Some(membership.changes());
        set.recompose();
        let s = set.clone();
        let task = crate::supervise::spawn(crate::supervise::REGISTRY_MEMBERSHIP, move || {
            let (s, membership, boot) = (s.clone(), membership.clone(), boot.take());
            async move {
                let changes = match boot {
                    Some(changes) => changes,
                    None => {
                        let changes = membership.changes();
                        s.recompose();
                        changes
                    }
                };
                topology::follow_membership(membership, changes, RECONCILE_PERIOD, move |_| {
                    s.recompose()
                })
                .await;
            }
        });
        Self { set, task }
    }

    /// The OPTIONS health-write seam. Writes land in the annotation overlay (never
    /// membership) and trigger a recompose.
    pub fn control(&self) -> Arc<dyn WorkerRegistryControl> {
        Arc::new(WorkerSetControl::new(self.set.clone()))
    }
}

impl Drop for ComposedWorkerRegistry {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl WorkerRegistry for ComposedWorkerRegistry {
    fn snapshot(&self) -> Vec<WorkerEntry> {
        self.set.snapshot()
    }
    fn places(&self) -> tokio::sync::watch::Receiver<Arc<[std::net::SocketAddr]>> {
        self.set.places()
    }
    fn probed(&self) -> Vec<WorkerEntry> {
        self.set.probed()
    }
    fn leaving(&self) -> Vec<WorkerEntry> {
        self.set.leaving()
    }
    fn routes_on_answers(&self) -> bool {
        self.set.routes_on_answers()
    }
    fn resolve(&self, id: &str) -> Option<WorkerEntry> {
        self.set.resolve(id)
    }
    fn lookup_by_address(&self, addr: &ProxyAddr) -> Option<WorkerEntry> {
        self.set.lookup_by_address(addr)
    }
    fn away_ordinals(&self) -> Vec<super::WorkerId> {
        self.set.away_ordinals()
    }
    fn rearm_departed(&self, addr: &ProxyAddr) {
        self.set.rearm_departed(addr)
    }
    fn synced(&self) -> bool {
        self.set.synced()
    }
    fn read_dead(&self) -> tokio::sync::broadcast::Receiver<super::WorkerId> {
        self.set.read_dead()
    }
    fn read_dead_now(&self) -> Vec<super::WorkerId> {
        self.set.read_dead_now()
    }
    fn read_recovered(&self) -> tokio::sync::broadcast::Receiver<super::WorkerId> {
        self.set.read_recovered()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::WorkerHealth;
    use topology::{Peer, SimulatedMembership};

    async fn told(places: &mut tokio::sync::watch::Receiver<Arc<[std::net::SocketAddr]>>) {
        let told = tokio::time::timeout(Duration::from_secs(5), places.changed()).await;
        told.expect("told in time").expect("the registry is up");
    }

    /// The places of the workers are told once each time one comes, moves or goes, and not
    /// when its health is written.
    #[tokio::test]
    async fn the_places_of_the_workers_are_told_as_they_change() {
        let sim = SimulatedMembership::new(vec![Peer::new("w0", "192.0.2.1")]);
        let reg = ComposedWorkerRegistry::spawn(Arc::new(sim.clone()), 5060, Clock::test_at(0));
        let mut places = reg.places();
        let at = |last: u8| std::net::SocketAddr::from(([192, 0, 2, last], 5060));
        assert_eq!(places.borrow_and_update()[..], [at(1)]);
        reg.control().set_health("w0", WorkerHealth::Alive);
        assert!(!places.has_changed().unwrap());
        sim.add(Peer::new("w1", "192.0.2.2"));
        told(&mut places).await;
        assert_eq!(places.borrow_and_update()[..], [at(1), at(2)]);
        sim.remove("w0");
        told(&mut places).await;
        assert_eq!(places.borrow_and_update()[..], [at(2)]);
    }

    /// Membership and probe-written health compose: the boot reconcile runs
    /// before `spawn` returns, a health write leaves membership alone, a
    /// membership add flows through the follower, and the written health
    /// survives it.
    #[tokio::test]
    async fn composes_membership_and_health_end_to_end() {
        let sim = SimulatedMembership::new(vec![Peer::new("w0", "10.0.0.1")]);
        let reg = ComposedWorkerRegistry::spawn(Arc::new(sim.clone()), 5060, Clock::test_at(0));
        let control = reg.control();

        let w0 = reg.resolve("w0").expect("w0 present after sync initial reconcile");
        assert_eq!(w0.health, WorkerHealth::Unknown);
        assert_eq!(w0.address, ProxyAddr::new("10.0.0.1", 5060));

        control.set_health("w0", WorkerHealth::Alive);
        assert_eq!(reg.resolve("w0").unwrap().health, WorkerHealth::Alive);

        sim.add(Peer::new("w1", "10.0.0.2"));
        let mut w1 = None;
        for _ in 0..100 {
            if let Some(w) = reg.resolve("w1") {
                w1 = Some(w);
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert!(w1.is_some(), "w1 picked up from membership delta");
        assert_eq!(reg.resolve("w0").unwrap().health, WorkerHealth::Alive);
        assert_eq!(reg.lookup_by_address(&ProxyAddr::new("10.0.0.2", 5060)).unwrap().id, "w1");
    }

    /// A membership whose snapshot panics once `broken` is set.
    struct Breaks {
        inner: SimulatedMembership,
        broken: std::sync::atomic::AtomicBool,
    }

    impl Membership for Breaks {
        fn snapshot(&self) -> Vec<Peer> {
            let broken = self.broken.load(std::sync::atomic::Ordering::SeqCst);
            assert!(!broken, "the snapshot source is broken");
            self.inner.snapshot()
        }
        fn changes(&self) -> tokio::sync::broadcast::Receiver<topology::MemberDelta> {
            self.inner.changes()
        }
    }

    /// A follower whose recompose panics on every pass is restarted and
    /// counted every time: the registry's supervisor outlives the panics.
    #[tokio::test(start_paused = true)]
    async fn a_follower_that_panics_on_every_pass_is_restarted_every_time() {
        use crate::supervise::{REGISTRY_MEMBERSHIP, RESTARTS};
        let source = Arc::new(Breaks {
            inner: SimulatedMembership::new(vec![Peer::new("w0", "10.0.0.1")]),
            broken: std::sync::atomic::AtomicBool::new(false),
        });
        let reg = ComposedWorkerRegistry::spawn(source.clone(), 5060, Clock::test_at(0));
        assert!(reg.resolve("w0").is_some(), "the boot recompose ran");
        let before = RESTARTS.count(REGISTRY_MEMBERSHIP);
        source.broken.store(true, std::sync::atomic::Ordering::SeqCst);
        tokio::time::sleep(RECONCILE_PERIOD + Duration::from_secs(3)).await;
        let counted = RESTARTS.count(REGISTRY_MEMBERSHIP) - before;
        assert!(counted >= 2, "each panicking run is restarted and counted, got {counted}");
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert!(
            RESTARTS.count(REGISTRY_MEMBERSHIP) - before > counted,
            "the supervisor still runs after {counted} panics"
        );
        assert!(!reg.task.is_finished(), "the follower's supervisor is alive");
    }
}
