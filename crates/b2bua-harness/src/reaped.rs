//! The calls-reaped oracle of a [`B2buaSut`]: every call created was reaped,
//! no per-call state survives, and the shell met no fault the test did not
//! declare.

use std::sync::atomic::{AtomicBool, Ordering};

use b2bua::metrics::shell::shell_faults;
use b2bua::metrics::B2buaMetrics;

use crate::B2buaSut;

/// The shell faults a run starts from, and whether its test declared some, or
/// a panic of the SUT's turns.
pub(crate) struct ShellFaults {
    since: u64,
    declared: AtomicBool,
    panics_declared: AtomicBool,
}

impl ShellFaults {
    /// The process's shell faults now, none declared.
    pub(crate) fn from_now() -> Self {
        Self {
            since: shell_faults(),
            declared: AtomicBool::new(false),
            panics_declared: AtomicBool::new(false),
        }
    }

    /// Assert, unless declared, that the store's sweep of `metrics` corrected
    /// nothing and no shell fault was met since the start.
    #[track_caller]
    fn assert_none(&self, metrics: &B2buaMetrics) {
        if self.declared.load(Ordering::Relaxed) {
            return;
        }
        assert_eq!(
            metrics.store_reconciled_total(),
            0,
            "store defect: the reaper sweep corrected {} store entr(ies)",
            metrics.store_reconciled_total()
        );
        let met = shell_faults().saturating_sub(self.since);
        assert_eq!(met, 0, "shell defect: {met} poisoned lock(s) recovered or task(s) restarted");
    }
}

impl B2buaSut {
    /// Declare that this test makes a turn of the SUT panic on purpose: the
    /// calls-reaped oracle no longer asserts check 11.
    pub fn expect_handler_panics(&self) {
        self.shell.panics_declared.store(true, Ordering::Relaxed);
    }

    /// Declare that this test injects a store, lock or task fault on purpose:
    /// the calls-reaped oracle no longer asserts check 8.
    pub fn expect_shell_faults(&self) {
        self.shell.declared.store(true, Ordering::Relaxed);
    }

    /// Checks 1–5 and 8–11 of [`assert_fully_reaped`](Self::assert_fully_reaped): every
    /// call created was reaped and no per-call state survives, the limiter
    /// aside. For a caller that judges the calls at one instant and the
    /// limiter after a later settle, which a release still in flight needs.
    #[track_caller]
    pub fn assert_calls_reaped(&self) {
        let (creations, removals) = (self.metrics.creations_total(), self.metrics.removals_total());
        assert_eq!(
            creations, removals,
            "call leak: creations ({creations}) != removals ({removals}) — a call \
             was created but never reaped"
        );
        assert_eq!(
            self.active_calls(),
            0,
            "call leak: {} live call(s) left in the map",
            self.active_calls()
        );
        assert_eq!(
            self.live.now().unborn_calls(),
            0,
            "admission leak: {} admitted new call(s) still counted unborn",
            self.live.now().unborn_calls()
        );
        assert_eq!(
            self.lock_count(),
            0,
            "lock leak: {} stranded per-call serialization lock(s)",
            self.lock_count()
        );
        // 4. (ADR-0020) the reaper's last-touched ledger mirrors the call map;
        //    a residue is a stamp leak.
        assert_eq!(
            self.live.now().touched_count(),
            0,
            "stamp leak: {} stranded last-touched ledger entr(ies)",
            self.live.now().touched_count()
        );
        // 5. the setup-CANCEL marks (the decision-application drop guard) are
        //    cleared on every teardown path; a residue is a mark leak.
        assert_eq!(
            self.live.now().setup_cancelled_count(),
            0,
            "mark leak: {} stranded setup-CANCEL mark(s)",
            self.live.now().setup_cancelled_count()
        );
        assert_eq!(
            self.live.now().setup_cancel_watch_count(),
            0,
            "watch leak: {} setup-CANCEL watch(es) outlived their turn",
            self.live.now().setup_cancel_watch_count()
        );
        let residue = self.live.now().state_residue();
        assert!(residue.is_empty(), "index leak: per-call indexes left non-empty: {residue:?}");
        let (queue, live) = (self.metrics.timer_queue_len(), self.metrics.timer_live());
        assert_eq!(
            (queue, live),
            (0, 0),
            "timer leak: {live} live timer(s), {} tombstone(s) left queued",
            queue.saturating_sub(live)
        );
        // 8. the store's sweep corrected nothing, and no lock was poisoned nor
        //    a supervised task restarted: each is a defect unless declared.
        self.shell.assert_none(&self.metrics);
        let panics = self.metrics.handler_panics_total();
        assert!(
            panics == 0 || self.shell.panics_declared.load(Ordering::Relaxed),
            "handler defect: {panics} turn(s) of the SUT panicked"
        );
    }
}
