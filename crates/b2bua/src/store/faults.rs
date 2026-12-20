//! Injectable store-fault seam (ADR-0023): the [`StoreFaults`] control handle
//! a test flips MID-CALL, read as the **live-path fault probe** the router
//! consults at the three live call-handling lookup sites
//! ([`LiveInitialInvite`]/[`LiveInDialog`]/[`LiveAudit`]). The seam is
//! generic: it carries no callflow logic, only "this read fails now".
//!
//! The live call-handling lookups (`resolve_from_sip_key_sync`/`peek`) are
//! infallible in-memory reads by architecture — live handling is NOT
//! converted to async store reads. Instead the router consults the probe
//! *before* the map read, making the existing sync lookup fallible.
//!
//! The **defined store-failure semantics** the router implements against the
//! live probes (deterministic; ADR-0023):
//!
//! - **Initial INVITE** (`LiveInitialInvite`): fail **closed** — a final
//!   `500 Server Internal Error` through the INVITE server txn (composing with
//!   the ADR-0022 no-100-then-silence guarantee), **no call created**, the
//!   per-call dispatch ephemera reclaimed via the orphan teardown.
//! - **In-dialog request** (`LiveInDialog` — BYE, re-INVITE, …): fail
//!   **closed** — `500` to that request; the call and its state stay untouched
//!   (deliberately distinct from the `481` lookup-*miss*). A retry after the
//!   store recovers proceeds normally. A request whose lookups found no call
//!   (`router::unroutable`) is probed too, as is a failed replica-index read.
//! - **Audit/keepalive timer** (`LiveAudit`): fail **open** — skip the probe
//!   cycle, keep the call up, and RE-ARM the keepalive timer so liveness
//!   detection resumes next interval (a store fault alone must never tear down
//!   an established call — the protected-calls invariant,
//!   `docs/testing/ha-acceptance.md`). Observable via
//!   `b2bua_store_fault_audit_skipped_total`.
//!
//! **HA scoping:** the probe defaults to no-fault and sits ONLY on the
//! live-serving lookup sites. The HA replication/reclaim paths — reclaim
//! discharge, the `(p,b)` reconciliation, the store write path — are
//! deliberately un-probed and behave exactly as before.
//!
//! [`LiveInitialInvite`]: StoreFaultPoint::LiveInitialInvite
//! [`LiveInDialog`]: StoreFaultPoint::LiveInDialog
//! [`LiveAudit`]: StoreFaultPoint::LiveAudit

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use super::call_store::StoreError;

/// A switchable fault point: one per live call-handling lookup site.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreFaultPoint {
    /// The initial-INVITE dialog-existence lookup (fail-closed 500).
    LiveInitialInvite,
    /// The in-dialog request per-event call fetch (fail-closed 500).
    LiveInDialog,
    /// The audit/keepalive timer's call read (fail-open skip + re-arm).
    LiveAudit,
}

#[derive(Default)]
struct Inner {
    live_initial_invite: AtomicBool,
    live_in_dialog: AtomicBool,
    live_audit: AtomicBool,
}

/// Shared, clone-cheap fault control handle. `Default` = **no faults** — the
/// production wiring passes exactly this, so the probe is a no-op read of an
/// atomic on the paths it guards. A test retains a clone and flips per-path
/// switches mid-call ([`arm`](Self::arm)/[`disarm`](Self::disarm)).
#[derive(Clone, Default)]
pub struct StoreFaults {
    inner: Arc<Inner>,
}

impl StoreFaults {
    /// A fresh all-disarmed handle (alias of `Default`).
    pub fn none() -> Self {
        Self::default()
    }

    fn cell(&self, point: StoreFaultPoint) -> &AtomicBool {
        match point {
            StoreFaultPoint::LiveInitialInvite => &self.inner.live_initial_invite,
            StoreFaultPoint::LiveInDialog => &self.inner.live_in_dialog,
            StoreFaultPoint::LiveAudit => &self.inner.live_audit,
        }
    }

    /// Make `point` fail from now on (until [`disarm`](Self::disarm)ed).
    pub fn arm(&self, point: StoreFaultPoint) {
        self.cell(point).store(true, Ordering::Relaxed);
    }

    /// Restore `point` to healthy.
    pub fn disarm(&self, point: StoreFaultPoint) {
        self.cell(point).store(false, Ordering::Relaxed);
    }

    /// Disarm every point (test teardown convenience).
    pub fn disarm_all(&self) {
        for p in [
            StoreFaultPoint::LiveInitialInvite,
            StoreFaultPoint::LiveInDialog,
            StoreFaultPoint::LiveAudit,
        ] {
            self.disarm(p);
        }
    }

    pub fn is_armed(&self, point: StoreFaultPoint) -> bool {
        self.cell(point).load(Ordering::Relaxed)
    }

    /// The fallible-lookup form: `Err(StoreError::Backend)` when `point` is
    /// armed, `Ok(())` otherwise. The router calls it before the sync map read
    /// it guards.
    pub fn check(&self, point: StoreFaultPoint) -> Result<(), StoreError> {
        if self.is_armed(point) {
            Err(StoreError::Backend(format!("injected store fault: {point:?}")))
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An armed point fails its own check alone, and `disarm_all` restores it.
    #[test]
    fn an_armed_point_trips_only_its_own_check() {
        let faults = StoreFaults::default();
        faults.arm(StoreFaultPoint::LiveInDialog);
        assert!(faults.check(StoreFaultPoint::LiveInDialog).is_err());
        assert!(faults.check(StoreFaultPoint::LiveAudit).is_ok());
        faults.disarm_all();
        assert!(faults.check(StoreFaultPoint::LiveInDialog).is_ok());
    }
}
