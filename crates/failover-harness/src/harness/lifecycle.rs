//! A worker's process ending and starting again: the crash that wipes its
//! memory, the reboot at a new pod IP, and the restart in place at the old one.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use b2bua::repl::ReplicatingCallStore;
use b2bua::B2buaCore;

use super::{incarnation_key, ReplicatedB2buaSut};
use crate::views::{Belief, Incarnation};

impl ReplicatedB2buaSut {
    /// CRASH: abort the core's tasks + park its pullers, then drop it and replace
    /// the store with a fresh empty one (memory wiped). The node is inert until
    /// [`reboot`](Self::reboot). Closing the core's tasks closes its repl
    /// connections cleanly (crash-to-close, not a fabric partition).
    pub fn crash(&mut self) {
        if let Some(mut core) = self.core.take() {
            core.abort();
            // Dropping `core` releases the last store/supervisor `Arc`s it held.
        }
        // Wipe memory: a lingering `get` now sees an empty store at this gen.
        self.store = Arc::new(ReplicatingCallStore::new(self.gen, self.clock.clone()));
        self.retire_incarnation("crash");
    }

    /// The ledger key of this node's live incarnation (`b1#g2`), also its
    /// worker identity.
    pub fn incarnation_key(&self) -> String {
        incarnation_key(&self.ordinal, self.gen)
    }

    /// Whether this incarnation observed its ordinal bound to another worker
    /// identity and stopped authoring (ADR-0055 §6). `false` while crashed.
    pub fn is_superseded(&self) -> bool {
        self.core.as_ref().is_some_and(|c| c.is_superseded())
    }

    /// Mark the live incarnation's process gone and record it on the ledger.
    fn retire_incarnation(&self, signal: &str) {
        self.alive.store(false, Ordering::SeqCst);
        self.views.record(
            &self.incarnation_key(),
            &self.ordinal,
            Belief::Dead { gen: self.gen },
            signal,
        );
    }

    /// Register the incarnation this node just spawned with the views ledger:
    /// its identity plus the live handles (supervisor peer links, drain latch,
    /// membership) the sampler and the cluster primitives read.
    pub(super) fn register_incarnation(&self, core: &B2buaCore) {
        self.views.register(Incarnation {
            ordinal: self.ordinal.clone(),
            gen: self.gen,
            sip_addr: self.sip_addr,
            repl_addr: self.wiring.listen_addr,
            alive: self.alive.clone(),
            supervisor: core.supervisor().cloned(),
            readiness: core.readiness(),
            membership: self.membership.clone(),
        });
    }

    /// The SIP address a reboot at the current `gen` binds on. Models a new pod
    /// IP: same port, a gen-stamped HOST (`127.0.<gen>.1`) so the reborn worker
    /// shares NO network endpoint with the dead incarnation — in-flight SIP toward
    /// the old IP is undeliverable, and the proxy must re-learn the address (via
    /// `registry.set_address`, the real k8s-EndpointSlice path) before in-dialog
    /// traffic routes to it again. Deterministic in `(base_port, gen)`.
    fn reboot_sip_addr(&self) -> SocketAddr {
        let octet = u8::try_from(self.gen).expect("gen fits a host octet (< 256 reboots)");
        SocketAddr::from(([127, 0, octet, 1], self.sip_base_addr.port()))
    }

    /// REBOOT: same ordinal + same repl listen addr, a fresh SIP endpoint on a
    /// NEW address (new pod IP — `reboot_sip_addr`), an
    /// EMPTY store at a NEW higher incarnation gen, a fresh server + supervisor →
    /// it re-bootstraps + resubscribes from its peers (the reboot path).
    /// Returns the new SIP address so the caller re-learns it into the proxy
    /// registry (and the report). After driving the clock its
    /// [`is_ready`](Self::is_ready) flips true once re-hydration completes.
    ///
    /// PRISTINE GUARANTEE (endurance invariant): aborting the prior core drops its
    /// `TimerService` (every per-call timer dies) and its SIP endpoint; the store
    /// is replaced with a fresh empty one. This method then HARD-ASSERTS the
    /// reborn node holds nothing — no live calls, no per-call locks — BEFORE any
    /// reclaim re-hydrates it. If a future change ever lets call context or a timer
    /// survive the wipe, this trips here at reboot, not three hours into endurance.
    pub async fn reboot(&mut self) -> SocketAddr {
        self.boot_next(true).await
    }

    /// RESTART IN PLACE: [`reboot`](Self::reboot) at the SIP address the dead
    /// incarnation held, as a container restarted inside its pod keeps the
    /// pod's IP. The proxy's membership reads no move; only the new process's
    /// probe answers tell it apart.
    pub async fn restart_in_place(&mut self) -> SocketAddr {
        self.boot_next(false).await
    }

    async fn boot_next(&mut self, new_ip: bool) -> SocketAddr {
        // Defensive: ensure any prior core is gone. Abort drops its TimerService +
        // SIP endpoint; the `store` swap below frees the prior store/changelog.
        if let Some(mut core) = self.core.take() {
            core.abort();
        }
        self.retire_incarnation("reboot");
        self.alive = Arc::new(AtomicBool::new(true));
        self.gen += 1;
        // New pod IP: rebind on a fresh address so there is no network continuity
        // with the dead incarnation. Update both the typed addr and the bind str
        // BEFORE `spawn_core` (which reads `sip_addr` for the worker's own config
        // and `sip_bind` for `bind_sut`).
        if new_ip {
            let new_addr = self.reboot_sip_addr();
            self.sip_addr = new_addr;
            self.sip_bind = new_addr.to_string();
        }
        let new_addr = self.sip_addr;
        let (setup, store, membership) = self.wiring.setup(self.gen, &self.clock).await;
        self.store = store;
        self.membership = membership;
        self.list_own_endpoint();
        let core = self.spawn_core(Some(setup)).await;
        self.register_incarnation(&core);
        self.core = Some(core);

        // Pristine BEFORE reclaim: no settle/advance has run since spawn, so the
        // supervisor's bootstrap pull has not materialised anything yet.
        assert_eq!(
            self.active_calls(),
            0,
            "rebooted {} must come up with zero live calls (pristine restart invariant)",
            self.ordinal,
        );
        assert_eq!(
            self.lock_count(),
            0,
            "rebooted {} must come up with zero per-call locks (pristine restart invariant)",
            self.ordinal,
        );
        new_addr
    }
}
