//! Simulated worker registry: drives worker membership and health from a test.
//! It is both a [`WorkerRegistry`] (the read seam) and a control handle
//! (`add`/`remove`/`set_health`/`set_acceptance`/`set_address`).
//!
//! It wraps the shared `WorkerSet`: the identity (ordinal and host) is a
//! [`topology::SimulatedMembership`]; the per-worker port, health and
//! acceptance are annotation presets. Each mutator
//! drives the membership or the overlay, then recomposes before it returns, so a
//! test asserts right after a mutation with no `.await`. The recompose reads the
//! membership snapshot, so no delta can be lost.

use std::sync::Arc;

use sip_clock::Clock;
use topology::{Peer, SimulatedMembership};

use crate::addr::ProxyAddr;
use crate::poison::{locked, SIMULATED_REGISTRY};

use super::projection::WorkerSet;
use super::{Acceptance, WorkerEntry, WorkerHealth, WorkerRegistry};

/// The `WorkerSet` port for a worker with no per-worker port; every simulated
/// worker carries its own.
const DEFAULT_PORT: u16 = 5060;

/// A registry whose membership/health is driven imperatively by a test. Cheap to
/// clone — clones share the same underlying state (the `Arc<WorkerSet>` and the
/// shared `SimulatedMembership`).
#[derive(Clone)]
pub struct SimulatedWorkerRegistry {
    set: Arc<WorkerSet>,
    membership: SimulatedMembership,
    /// Each worker's per-worker port, kept across a not-ready window so
    /// [`set_ready`](Self::set_ready) can re-seed it on the return.
    ports: Arc<std::sync::Mutex<std::collections::HashMap<String, u16>>>,
}

impl SimulatedWorkerRegistry {
    pub fn new(initial: Vec<WorkerEntry>) -> Self {
        Self::build(initial, Clock::system())
    }

    /// Build with an injected clock (tests use `Clock::test_at(..)` so the
    /// departed-address windows advance with `tokio::time`).
    pub fn with_clock(initial: Vec<WorkerEntry>, clock: Clock) -> Self {
        Self::build(initial, clock)
    }

    fn build(initial: Vec<WorkerEntry>, clock: Clock) -> Self {
        let peers =
            initial.iter().map(|e| Peer::new(e.id.clone(), e.address.host.clone())).collect();
        let membership = SimulatedMembership::new(peers);
        let set =
            Arc::new(WorkerSet::new(Arc::new(membership.clone()), DEFAULT_PORT, clock.clone()));
        let ports = initial.iter().map(|e| (e.id.clone(), e.address.port)).collect();
        for e in &initial {
            set.preset(&e.id, e.address.host.clone(), e.address.port, e.health, e.acceptance);
        }
        set.recompose();
        Self { set, membership, ports: Arc::new(std::sync::Mutex::new(ports)) }
    }

    /// Add (or replace) a worker. Identity (ordinal + host) flows through the
    /// topology membership; the proxy's port/health/acceptance are seeded as an
    /// annotation preset, then the eager recompose materialises the entry.
    pub fn add(&self, entry: WorkerEntry) {
        self.set.preset(
            &entry.id,
            entry.address.host.clone(),
            entry.address.port,
            entry.health,
            entry.acceptance,
        );
        locked(&self.ports, SIMULATED_REGISTRY).insert(entry.id.clone(), entry.address.port);
        self.membership.add(Peer::new(entry.id.clone(), entry.address.host.clone()));
        self.set.recompose();
    }

    /// Remove a worker (no-op if absent). Membership prunes the ordinal; the
    /// recompose drops its annotation.
    pub fn remove(&self, id: &str) {
        if self.membership.resolve(id).is_none() {
            return;
        }
        locked(&self.ports, SIMULATED_REGISTRY).remove(id);
        self.membership.remove(id);
        self.set.recompose();
    }

    /// Set a worker's endpoint `ready` condition (no-op if unknown). The worker
    /// stays a member; a `ready=false` one leaves the projection and its address
    /// is tombstoned while another member reads ready, a `ready=true` one is
    /// routed again on the health the probe holds for it (ADR-0031 D1). The
    /// orchestrator's condition, never the probe's health.
    pub fn set_ready(&self, id: &str, ready: bool) {
        let Some(cur) = self.membership.resolve(id) else {
            return;
        };
        self.set_conditions(id, ready, cur.terminating);
    }

    /// Set a worker's endpoint `ready` and `terminating` conditions at once
    /// (no-op if unknown), as [`set_ready`](Self::set_ready) does. A terminating
    /// worker that reads ready again joins afresh, its record gone: its
    /// per-worker port is re-seeded, the rest is what a fresh join gets.
    pub fn set_conditions(&self, id: &str, ready: bool, terminating: bool) {
        let Some(cur) = self.membership.resolve(id) else {
            return;
        };
        if ready && !cur.ready && cur.terminating {
            if let Some(port) = locked(&self.ports, SIMULATED_REGISTRY).get(id).copied() {
                self.set.preset(
                    id,
                    cur.host.clone(),
                    port,
                    WorkerHealth::Unknown,
                    Acceptance::Accept,
                );
            }
        }
        self.membership.set_conditions(id, ready, terminating);
        self.set.recompose();
    }

    /// Set a worker's health (no-op if unknown or unchanged). Health is a
    /// proxy-layer concern (annotation overlay), never membership.
    pub fn set_health(&self, id: &str, health: WorkerHealth) {
        self.set.set_health(id, health);
    }

    /// Set a worker's acceptance of new calls (no-op if unknown or unchanged).
    pub fn set_acceptance(&self, id: &str, acceptance: Acceptance) {
        self.set.set_acceptance(id, acceptance);
    }

    /// Change a worker's address (no-op if unknown, unchanged, or terminating and
    /// not ready: the worker is judged at it, routed or not). The host is
    /// membership identity (driven through topology, preserving health); the
    /// port is the proxy's per-worker annotation.
    /// The address a host change leaves reads departed for its window.
    pub fn set_address(&self, id: &str, address: ProxyAddr) {
        let Some(cur) = self.set.probed().into_iter().find(|w| w.id == id) else {
            return;
        };
        if cur.address == address {
            return;
        }
        locked(&self.ports, SIMULATED_REGISTRY).insert(id.to_string(), address.port);
        if cur.address.host != address.host {
            self.set.preset(id, address.host.clone(), address.port, cur.health, cur.acceptance);
            let member = self.membership.resolve(id);
            let conditions = member.map_or((true, false), |m| (m.ready, m.terminating));
            self.membership.change_address(Peer::with_conditions(
                id.to_string(),
                address.host.clone(),
                conditions.0,
                conditions.1,
            ));
            self.set.recompose();
            self.set.depart(cur.address, id);
        } else {
            self.set.set_port_override(id, address.port);
            self.set.recompose();
        }
    }

    /// The cluster membership identity backing this registry (test introspection).
    pub fn membership(&self) -> &SimulatedMembership {
        &self.membership
    }

    /// A health-write [`WorkerRegistryControl`](super::control::WorkerRegistryControl)
    /// over this pool — the same `WorkerSet` adapter the production registries
    /// hand out, so probe wiring in tests matches the runner's exactly.
    pub fn control(&self) -> Arc<dyn super::control::WorkerRegistryControl> {
        Arc::new(super::control::WorkerSetControl::new(self.set.clone()))
    }
}

impl WorkerRegistry for SimulatedWorkerRegistry {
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

    #[test]
    fn add_set_health_set_acceptance_remove_update_state() {
        let reg = SimulatedWorkerRegistry::with_clock(vec![], Clock::test_at(1_000));
        reg.add(WorkerEntry::alive("b2b-1", ProxyAddr::new("10.0.0.2", 5070)));
        assert_eq!(reg.resolve("b2b-1").unwrap().address, ProxyAddr::new("10.0.0.2", 5070));
        assert_eq!(reg.resolve("b2b-1").unwrap().health, WorkerHealth::Alive);

        reg.set_acceptance("b2b-1", Acceptance::Refuse);
        let w = reg.resolve("b2b-1").unwrap();
        assert_eq!((w.health, w.acceptance), (WorkerHealth::Alive, Acceptance::Refuse));
        assert!(w.is_alive() && !w.accepts_new_calls());

        reg.set_health("b2b-1", WorkerHealth::Dead);
        let w = reg.resolve("b2b-1").unwrap();
        assert_eq!((w.health, w.acceptance), (WorkerHealth::Dead, Acceptance::Refuse));

        reg.remove("b2b-1");
        assert!(reg.snapshot().is_empty());
    }

    #[test]
    fn set_ready_false_places_no_call_and_keeps_the_worker_judged() {
        let reg = SimulatedWorkerRegistry::with_clock(vec![], Clock::test_at(0));
        reg.add(WorkerEntry::alive("w", ProxyAddr::new("10.0.0.1", 5070)));
        reg.add(WorkerEntry::alive("other", ProxyAddr::new("10.0.0.2", 5070)));
        let addr = ProxyAddr::new("10.0.0.1", 5070);

        reg.set_ready("w", false);
        assert!(reg.snapshot().iter().all(|w| w.id != "w"), "no new call while not ready");
        assert_eq!(reg.resolve("w").unwrap().health, WorkerHealth::Alive, "its dialogs stay");
        assert_eq!(reg.lookup_by_address(&addr).unwrap().health, WorkerHealth::Alive);
        assert!(reg.membership().resolve("w").is_some(), "still a member");

        reg.set_ready("w", true);
        assert!(reg.snapshot().iter().any(|w| w.id == "w"), "placed again");
        assert_eq!(reg.resolve("w").unwrap().address, addr, "the per-worker port survives");
        reg.set_ready("ghost", false);
    }

    #[test]
    fn set_address_host_change_flows_through_topology() {
        let reg = SimulatedWorkerRegistry::with_clock(vec![], Clock::test_at(0));
        reg.add(WorkerEntry::alive("w", ProxyAddr::new("10.0.0.1", 5070)));
        reg.set_address("w", ProxyAddr::new("10.0.0.9", 5070));
        assert_eq!(reg.resolve("w").unwrap().address, ProxyAddr::new("10.0.0.9", 5070));
        assert_eq!(reg.resolve("w").unwrap().health, WorkerHealth::Alive);
        assert_eq!(reg.membership().resolve("w").unwrap().host, "10.0.0.9");
        let left = reg.lookup_by_address(&ProxyAddr::new("10.0.0.1", 5070));
        assert_eq!(left.map(|w| (w.id, w.health)), Some(("w".into(), WorkerHealth::Dead)));
    }

    #[test]
    fn set_address_port_only_change_is_proxy_local() {
        let reg = SimulatedWorkerRegistry::with_clock(vec![], Clock::test_at(0));
        reg.add(WorkerEntry::alive("w", ProxyAddr::new("10.0.0.1", 5070)));
        reg.set_address("w", ProxyAddr::new("10.0.0.1", 5080));
        assert_eq!(reg.resolve("w").unwrap().address, ProxyAddr::new("10.0.0.1", 5080));
        assert_eq!(reg.membership().resolve("w").unwrap().host, "10.0.0.1");
    }

    /// Many membership changes then a removal converge to the current set: the
    /// recompose reads the snapshot, so no delta can be lost.
    #[test]
    fn bulk_membership_changes_converge() {
        let reg = SimulatedWorkerRegistry::with_clock(
            vec![
                WorkerEntry::alive("keep", ProxyAddr::new("10.0.0.1", 5070)),
                WorkerEntry::alive("drop", ProxyAddr::new("10.0.0.2", 5070)),
            ],
            Clock::test_at(0),
        );
        assert!(reg.resolve("keep").is_some() && reg.resolve("drop").is_some());
        for i in 0..300 {
            reg.add(WorkerEntry::alive(format!("ghost{i}"), ProxyAddr::new("10.9.9.9", 5070)));
        }
        reg.remove("drop");
        assert!(reg.resolve("drop").is_none(), "removed worker is dropped from the proxy view");
        assert!(reg.resolve("keep").is_some(), "surviving worker kept (no spurious removal)");
        assert_eq!(reg.resolve("keep").unwrap().address, ProxyAddr::new("10.0.0.1", 5070));
    }
}
