//! The end of a run, R3: once its calls are over, the limiter holds none of
//! their sets, each released at its call's end rather than freed by its
//! lease, and within the copy lifetime no worker holds a call, copy, SIP
//! transaction or call timer; and to its very end nothing of a worker or of a
//! proxy panicked, unless the run declares it. [`FailoverHarness::tear_down`]
//! asserts it; the harness's drop fails a run whose workers never met it.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use b2bua::metrics::B2buaMetrics;
use b2bua::node::holdings::{Holdings, HoldingsProbe};
use b2bua::node::panics::PanicsProbe;
use call_limiter::{CallStore, LimiterConfig};
use sip_clock::Clock;
use sip_proxy::ProxyMetrics;

use super::lapses::Lapses;
use super::FailoverHarness;
use crate::TRANSACTION_LINGER;

/// Every worker incarnation and every proxy of a run and every limiter it
/// watches, read at its teardown.
#[derive(Default)]
pub(crate) struct Remains {
    incarnations: Mutex<Vec<Watched>>,
    proxies: Mutex<Vec<(SocketAddr, Arc<ProxyMetrics>)>>,
    limiters: Mutex<Vec<Arc<CallStore>>>,
    pub(super) lapses: Lapses,
    torn_down: AtomicBool,
    /// The run makes a worker or a proxy panic on purpose.
    panics_declared: AtomicBool,
    /// [`shell_faults`] as the run started: the process counts them, its earlier
    /// runs' too.
    shell_since: u64,
    /// The RFC audit of the run's trace as its calls ended, which the drop
    /// gates on.
    audit: Mutex<Option<Vec<(String, String)>>>,
}

/// The locks this process recovered from poison and the tasks of a worker or of
/// a proxy it restarted, so far.
fn shell_faults() -> u64 {
    use sip_proxy::supervise::{RESTARTS, TASKS};
    let proxys: u64 = (0..TASKS.len()).map(|at| RESTARTS.count_at(at)).sum();
    b2bua::metrics::shell::shell_faults() + proxys
}

impl Remains {
    pub(super) fn from_now() -> Self {
        Self { shell_since: shell_faults(), ..Self::default() }
    }

    /// The RFC audit the teardown took, once.
    pub(super) fn take_audit(&self) -> Option<Vec<(String, String)>> {
        self.audit.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take()
    }
}

/// One worker incarnation: read while its process lives, its metrics past it.
struct Watched {
    key: String,
    alive: Arc<AtomicBool>,
    holdings: HoldingsProbe,
    copy_lifetime: Duration,
    metrics: (B2buaMetrics, PanicsProbe),
}

impl Watched {
    /// What panicked of it and was contained.
    fn panics(&self) -> u64 {
        let (worker, under) = &self.metrics;
        worker.contained_panics_total() + under()
    }
}

impl Remains {
    /// Watch the incarnation `key` while `alive` holds.
    pub(crate) fn watch(
        &self,
        key: String,
        alive: Arc<AtomicBool>,
        holdings: HoldingsProbe,
        copy_lifetime: Duration,
        metrics: (B2buaMetrics, PanicsProbe),
    ) {
        let watched = Watched { key, alive, holdings, copy_lifetime, metrics };
        self.incarnations.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(watched);
    }

    /// Watch the proxy at `at`.
    pub(crate) fn watch_proxy(&self, at: SocketAddr, metrics: Arc<ProxyMetrics>) {
        let mut proxies = self.proxies.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        proxies.push((at, metrics));
    }

    /// Whether a teardown is owed: some worker ran, and no teardown ran.
    pub(crate) fn owed(&self) -> bool {
        !self.torn_down.load(Ordering::SeqCst)
            && !self
                .incarnations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_empty()
    }

    /// What each living incarnation holds, by its key. Panics on a living
    /// incarnation that cannot be read: its worker was dropped before the
    /// teardown, which then would check nothing of it.
    fn held(&self) -> Vec<(String, Holdings)> {
        let incarnations =
            self.incarnations.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        incarnations
            .iter()
            .filter(|w| w.alive.load(Ordering::SeqCst))
            .map(|w| {
                let holdings = (w.holdings)().unwrap_or_else(|| {
                    panic!("R3: worker {} was dropped before its teardown read it", w.key)
                });
                (w.key.clone(), holdings)
            })
            .collect()
    }

    /// The incarnations, dead ones included, and the proxies whose turns panicked,
    /// by key.
    fn panicked(&self) -> Vec<String> {
        let incarnations =
            self.incarnations.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let panicked = incarnations.iter().filter(|w| w.panics() > 0);
        let workers = panicked.map(|w| w.key.clone());
        let proxies = self.proxies.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let panicked = proxies.iter().filter(|(_, metrics)| metrics.contained_panics() > 0);
        workers.chain(panicked.map(|(at, _)| format!("the proxy at {at}"))).collect()
    }

    /// The longest copy lifetime of a living incarnation.
    fn copy_lifetime(&self) -> Duration {
        let incarnations =
            self.incarnations.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        incarnations
            .iter()
            .filter(|w| w.alive.load(Ordering::SeqCst))
            .map(|w| w.copy_lifetime)
            .max()
            .unwrap_or_default()
    }

    /// The sets the watched limiters hold.
    fn limited(&self) -> i64 {
        let limiters = self.limiters.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        limiters.iter().map(|l| l.stats().current_total).sum()
    }

    /// The calls whose sets the watched limiters' leases freed.
    fn lapsed(&self) -> u64 {
        let limiters = self.limiters.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        limiters.iter().map(|l| l.stats().lease_expired_calls).sum()
    }

    /// The living incarnations that hold a call, by key.
    fn calling(&self) -> Vec<String> {
        self.held().into_iter().filter(|(_, h)| h.holds_a_call()).map(|(key, _)| key).collect()
    }
}

impl FailoverHarness {
    /// Declare that this run makes a worker or a proxy panic on purpose: the
    /// teardown no longer fails on one.
    pub fn expect_handler_panics(&self) {
        self.harness.remains.panics_declared.store(true, Ordering::SeqCst);
    }

    /// Count the sets `limiter` holds in the run's teardown.
    pub fn watch_limiter(&self, limiter: Arc<CallStore>) {
        let remains = &self.harness.remains;
        remains.limiters.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(limiter);
    }

    /// A limiter store under `config` on the test clock, watched by the
    /// run's teardown: the one way a run builds the store its limiter
    /// server serves, so no run skips R3's limiter clause.
    pub fn limiter_store(&self, config: LimiterConfig) -> Arc<CallStore> {
        let store = Arc::new(CallStore::new(config, Clock::test_at(0)));
        self.watch_limiter(store.clone());
        store
    }

    /// **R3 at the end of a run**, called once its calls are over. Within
    /// [`TRANSACTION_LINGER`] no living worker holds a call and every
    /// watched limiter is back at zero, no set freed by its lease unless the
    /// run [lost a call no copy knows ended](Self::lost_a_call_no_copy_knows_ended) or
    /// [declared a known defect's lapses](Self::lapses_owned_by); no turn of
    /// any incarnation or proxy panicked, nor what a turn sends, unless the run
    /// [declared it](Self::expect_handler_panics), and no lock was poisoned nor
    /// task restarted, both read once more at the very end; then,
    /// past the longest copy lifetime
    /// (reboot budget and one replica reap), no living worker holds anything
    /// of any call: no call, copy, SIP transaction or call timer. Panics on
    /// the first clause broken, naming the worker and what it holds. The
    /// run's report, when still owed, and its RFC audit are taken once its
    /// calls are over: they cover the calls, not the quiet lifetime after.
    pub async fn tear_down(&self) {
        let remains = &self.harness.remains;
        remains.torn_down.store(true, Ordering::SeqCst);
        let step = Duration::from_millis(200);
        let mut waited = Duration::ZERO;
        while waited < TRANSACTION_LINGER
            && (remains.limited() > 0 || !remains.calling().is_empty())
        {
            sip_clock::testkit::advance_settled(step).await;
            waited += step;
        }
        let calling = remains.calling();
        assert!(
            calling.is_empty(),
            "[{}] R3: the run ended with a call on {}: a test ends its calls",
            self.name,
            calling.join(", "),
        );
        let limited = remains.limited();
        assert_eq!(limited, 0, "[{}] R3: the limiter holds {limited} set(s) at the end", self.name);
        if let Some(why) = remains.lapses.breach(remains.lapsed()) {
            panic!("[{}] {why}", self.name);
        }
        self.assert_nothing_contained();
        if self.report_on_drop.get() {
            let write = std::panic::AssertUnwindSafe(|| self.write_report_on_drop());
            let _ = std::panic::catch_unwind(write);
            self.disarm_report_on_drop();
        }
        let audit = self.rfc_audit_findings();
        *remains.audit.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(audit);
        let lifetime = remains.copy_lifetime();
        sip_clock::testkit::advance_settled(lifetime).await;
        let left: Vec<_> = remains
            .held()
            .into_iter()
            .filter(|(_, h)| !h.is_empty())
            .map(|(key, h)| format!("{key} {h:?}"))
            .collect();
        assert!(
            left.is_empty(),
            "[{}] R3: {lifetime:?} after its calls ended, a worker still holds: {}",
            self.name,
            left.join("; "),
        );
        self.assert_nothing_contained();
    }

    /// No worker nor proxy panicked so far, unless the run declares it, and no
    /// lock was poisoned nor task restarted.
    fn assert_nothing_contained(&self) {
        let remains = &self.harness.remains;
        let panicked = remains.panicked();
        assert!(
            panicked.is_empty() || remains.panics_declared.load(Ordering::SeqCst),
            "[{}] handler defect: a turn panicked on {}",
            self.name,
            panicked.join(", "),
        );
        let met = shell_faults().saturating_sub(remains.shell_since);
        assert_eq!(
            met, 0,
            "[{}] shell defect: {met} poisoned lock(s) recovered or task(s) restarted",
            self.name
        );
    }

    /// What each living worker incarnation holds now, by its key: what the
    /// teardown reads.
    pub fn holdings(&self) -> Vec<(String, Holdings)> {
        self.harness.remains.held()
    }
}
