//! The calls-reaped oracle of a [`B2buaSut`]: every call created was reaped,
//! no per-call state survives, and the shell met no fault the test did not
//! declare; and the conditions a test settles on before it.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use b2bua::metrics::shell::shell_faults;
use b2bua::metrics::B2buaMetrics;
use b2bua::node::panics::PanicsProbe;
use tokio::time::Instant;

use crate::{settle_until, B2buaSut};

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

/// What one worker counts, and what panicked under it.
pub(crate) type Counted = (B2buaMetrics, PanicsProbe);

impl B2buaSut {
    /// [`is_released`](Self::is_released) and the timer service holds
    /// nothing, which forgets a call's timers on a task of its own: the
    /// condition to settle on before
    /// [`assert_fully_reaped`](Self::assert_fully_reaped), for the second
    /// [`settle_until`] waits at most. Over a longer wait a leaked timer fires
    /// unseen: settle on `is_released` first.
    pub fn is_reaped(&self) -> bool {
        self.is_released() && self.timers_cleared()
    }

    /// Every call created has been removed and every limiter release the
    /// worker queued has been answered or dropped, whatever timers are left.
    /// A call leaves the map ([`active_calls`](Self::active_calls)) before
    /// its removal is counted, so `active_calls() == 0` alone can hold while
    /// a removal is still pending; and a call is removed before its release
    /// leaves the worker's release queue.
    pub fn is_released(&self) -> bool {
        self.calls_reaped() && self.limiter_releases_waiting() == 0
    }

    /// [`assert_fully_reaped`](Self::assert_fully_reaped) for calls that end
    /// on timers of their own, once they are released or `bound` elapsed.
    pub async fn assert_fully_reaped_within(&self, bound: Duration) {
        let deadline = Instant::now() + bound;
        while !self.is_released() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        settle_until(|| self.is_reaped()).await;
        self.assert_fully_reaped();
    }

    /// The timer service holds no live timer and no tombstone, as it last
    /// published.
    pub(crate) fn timers_cleared(&self) -> bool {
        self.metrics.timer_queue_len() == 0 && self.metrics.timer_live() == 0
    }

    /// Every call created has been removed and no admitted new call is left
    /// unborn, whatever the limiter releases they owe.
    pub fn calls_reaped(&self) -> bool {
        self.metrics.removals_total() == self.metrics.creations_total()
            && self.live.now().active_calls() == 0
            && self.live.now().unborn_calls() == 0
    }

    /// Declare that this test makes a turn of the SUT, or a task its calls share,
    /// panic on purpose: the calls-reaped oracle no longer asserts check 11.
    pub fn expect_handler_panics(&self) {
        self.shell.panics_declared.store(true, Ordering::Relaxed);
    }

    /// What panicked and was contained, on every incarnation of the worker and on
    /// its backup.
    fn contained_panics(&self) -> u64 {
        let backup = self
            .backup
            .as_ref()
            .map_or(0, |(worker, under)| worker.contained_panics_total() + under());
        self.metrics.contained_panics_total() + self.live.panics() + backup
    }

    /// The metrics of the backup of a SUT that has one, under a replay.
    pub fn backup_metrics(&self) -> Option<&B2buaMetrics> {
        self.backup.as_ref().map(|(worker, _)| worker)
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
        self.assert_nothing_contained();
    }

    /// Checks 8 and 11 of [`assert_fully_reaped`](Self::assert_fully_reaped): the
    /// store's sweep corrected nothing, no lock was poisoned nor a supervised
    /// task restarted, and nothing panicked, unless the test declared it. They
    /// hold to the end of the run.
    #[track_caller]
    pub(crate) fn assert_nothing_contained(&self) {
        self.shell.assert_none(&self.metrics);
        let panics = self.contained_panics();
        assert!(
            panics == 0 || self.shell.panics_declared.load(Ordering::Relaxed),
            "handler defect: {panics} turn(s) of the SUT panicked"
        );
    }
}
