//! The call limiter client a runner builds from its env (ADR-0040 decision 10).
//!
//! No `LIMITER_URL`: [`NoopLimiter`], no call is counted. Otherwise the HTTP
//! client to its `host:port`, whose name is looked up once at boot, waiting
//! at most one breaker probe period. A name that has not resolved by then
//! leaves the client without an address, so the worker's breaker starts open
//! and its probe looks the name up every period; a boot lookup that lands
//! after the wait is kept, and the next probe closes the breaker. Releases go
//! through a client of their own (`HttpCallLimiter::with_release_client`)
//! with connections and a breaker of its own over the same target: the
//! worker sends them from its control thread, so none rides a connection the
//! main runtime drives, and a moved name is followed by both. A release that
//! meets a lookup the main runtime started waits on it within its budget.

use std::sync::Arc;
use std::time::Duration;

use b2bua::limiter::http::HttpCallLimiter;
use b2bua::limiter::{CallLimiter, NoopLimiter};
use http_net::{BackendClient, BackendConfig, HttpTransport, NameResolver, ResolvedTarget};

/// What the limiter client is built from.
pub(crate) struct LimiterClientSettings {
    /// The limiter's `host:port`; `None` runs without a limiter.
    pub hostport: Option<String>,
    /// The admit and health budget.
    pub timeout: Duration,
    /// The client's breaker, lookups and connections.
    pub backend: BackendConfig,
    /// The refresh budget.
    pub refresh_timeout: Duration,
    /// The release budget.
    pub release_timeout: Duration,
    /// The longest boot waits for the name's first lookup.
    pub boot_lookup: Duration,
}

/// The limiter client `settings` state, sending over `transport` and looking
/// its name up with `resolver`. See the module doc.
pub(crate) async fn limiter_client(
    settings: &LimiterClientSettings,
    transport: Arc<dyn HttpTransport>,
    resolver: Arc<dyn NameResolver>,
) -> Arc<dyn CallLimiter> {
    let Some(hostport) = settings.hostport.as_deref() else {
        return Arc::new(NoopLimiter);
    };
    let config = &settings.backend;
    let target = Arc::new(ResolvedTarget::name_with_lookup(hostport, resolver, config.lookup));
    let client_of = |transport| {
        BackendClient::new(transport, target.clone(), config.client.clone(), config.breaker.clone())
    };
    let releases = client_of(transport.clone());
    let backend = client_of(transport);
    let client = HttpCallLimiter::with_client(backend, settings.timeout)
        .with_release_client(releases)
        .with_refresh_timeout(settings.refresh_timeout)
        .with_release_timeout(settings.release_timeout);
    // A name still unresolved leaves the client without an address: the
    // breaker logs its open start.
    client.lookup(settings.boot_lookup).await;
    Arc::new(client)
}

#[cfg(test)]
mod release_lane_tests;

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use b2bua::metrics::{LimiterFailure, LimiterOp};
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    use async_trait::async_trait;
    use b2bua::limiter::bounded::BoundedLimiter;
    use b2bua::limiter::breaker::BreakerLimiter;
    use b2bua::limiter::lease::LimiterLease;
    use b2bua::limiter::refresh_batch::{RefreshBatch, RefreshBatchConfig};
    use b2bua::limiter::release_queue::{ReleaseQueue, ReleaseQueueConfig};
    use b2bua::limiter::{AdmitOutcome, LimiterEntry, LimiterHeld, LimiterReports, ReleaseAnswer};
    use b2bua::metrics::B2buaMetrics;
    use call_limiter::{CallStore, LimiterConfig, LimiterMetrics, LimiterServer};
    use http_net::{
        BindError, HttpError, HttpRequest, HttpResponse, HttpServerHandle, HttpService,
    };
    use http_net_testkit::{Fault, SimulatedHttpNetwork};
    use sip_clock::testkit::settle;
    use sip_clock::Clock;

    use super::*;

    const PROBE: Duration = Duration::from_secs(1);

    /// The limiter client's defaults under a 150 ms admit budget.
    fn backend() -> BackendConfig {
        BackendConfig::new(64, Duration::from_millis(150), "/v1/health")
    }
    const NAME: &str = "limiter:8080";
    /// Past the probe's tick, the time its request takes on the simulated
    /// network (1 ms per hop), in 1 ms steps.
    const EPSILON_MS: u32 = 10;

    /// Let `d` pass, then [`EPSILON_MS`] for the requests it started.
    async fn elapse(d: Duration) {
        tokio::time::advance(d).await;
        settle().await;
        for _ in 0..EPSILON_MS {
            tokio::time::advance(Duration::from_millis(1)).await;
            settle().await;
        }
    }

    /// Let `d` pass in 5 ms steps, every task settled after each.
    async fn run_for(d: Duration) {
        let step = Duration::from_millis(5);
        let mut left = d;
        while !left.is_zero() {
            let now = left.min(step);
            tokio::time::advance(now).await;
            settle().await;
            left -= now;
        }
    }

    /// The names the test has made resolvable, each lookup answering after
    /// `delay`; counts every lookup and the most in flight at once.
    #[derive(Default)]
    struct Names {
        known: Mutex<HashMap<String, SocketAddr>>,
        delay: Mutex<Duration>,
        lookups: AtomicUsize,
        in_flight: AtomicUsize,
        most_in_flight: AtomicUsize,
    }

    impl Names {
        fn point(&self, name: &str, addr: SocketAddr) {
            self.known.lock().unwrap().insert(name.into(), addr);
        }

        fn slow(&self, delay: Duration) {
            *self.delay.lock().unwrap() = delay;
        }
    }

    #[async_trait]
    impl NameResolver for Names {
        async fn resolve(&self, name: &str) -> Vec<SocketAddr> {
            self.lookups.fetch_add(1, Ordering::SeqCst);
            let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.most_in_flight.fetch_max(now, Ordering::SeqCst);
            let delay = *self.delay.lock().unwrap();
            tokio::time::sleep(delay).await;
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            self.known.lock().unwrap().get(name).copied().into_iter().collect()
        }
    }

    /// The simulated network, counting every request sent through it.
    struct Counting {
        net: SimulatedHttpNetwork,
        sent: AtomicUsize,
    }

    #[async_trait]
    impl HttpTransport for Counting {
        async fn serve(
            &self,
            addr: SocketAddr,
            service: Arc<dyn HttpService>,
        ) -> Result<Box<dyn HttpServerHandle>, BindError> {
            self.net.serve(addr, service).await
        }
        async fn request(
            &self,
            dst: SocketAddr,
            req: HttpRequest,
        ) -> Result<HttpResponse, HttpError> {
            self.sent.fetch_add(1, Ordering::SeqCst);
            self.net.request(dst, req).await
        }
    }

    /// Two limiters on one network, and the names that lead to them.
    struct Lab {
        net: Arc<Counting>,
        names: Arc<Names>,
        a: (SocketAddr, Arc<CallStore>),
        b: (SocketAddr, Arc<CallStore>),
        _servers: Vec<Box<dyn HttpServerHandle>>,
    }

    impl Lab {
        async fn new() -> Self {
            let net =
                Arc::new(Counting { net: SimulatedHttpNetwork::new(), sent: AtomicUsize::new(0) });
            let (a, served_a) = limiter_at(&net, "10.0.0.1:8080").await;
            let (b, served_b) = limiter_at(&net, "10.0.0.2:8080").await;
            Self { net, names: Arc::default(), a, b, _servers: vec![served_a, served_b] }
        }

        fn sent(&self) -> usize {
            self.net.sent.load(Ordering::SeqCst)
        }

        /// The runner's client for [`NAME`], behind the worker's admit bound
        /// and breaker policy (the default rule, a [`PROBE`] period) with its
        /// release queue running. Composed by hand rather than by the worker handle:
        /// these tests read each release's own answer and the learnt lease,
        /// which the handle (a queued release, the refresh period) does not
        /// state.
        async fn worker(&self) -> Worker {
            let settings = LimiterClientSettings {
                hostport: Some(NAME.into()),
                timeout: Duration::from_millis(150),
                backend: backend(),
                refresh_timeout: Duration::from_secs(2),
                release_timeout: Duration::from_secs(2),
                boot_lookup: PROBE,
            };
            let client = limiter_client(&settings, self.net.clone(), self.names.clone()).await;
            let metrics = B2buaMetrics::new();
            let lease = LimiterLease::starting_at(Duration::from_secs(120));
            client.report_to(LimiterReports::new(&lease, metrics.clone()));
            let bounds = ReleaseQueueConfig { lease: lease.clone(), cap: 10 };
            let releases = ReleaseQueue::new(client.clone(), bounds, metrics.clone());
            tokio::spawn(releases.clone().run());
            let bounds =
                RefreshBatchConfig { tick: PROBE, max: 100, lease: lease.clone(), cap: 10 };
            let refreshes = RefreshBatch::new(client.clone(), bounds, metrics.clone(), |_| {});
            tokio::spawn(refreshes.clone().run());
            let (limiter, breaker) = BreakerLimiter::guard(
                BoundedLimiter::wrap(client, metrics.clone()),
                releases,
                refreshes,
                metrics.clone(),
            );
            tokio::spawn(breaker.expect("the HTTP client is guarded").run());
            settle().await;
            Worker { limiter, metrics, lease }
        }
    }

    struct Worker {
        limiter: Arc<dyn CallLimiter>,
        metrics: B2buaMetrics,
        /// The lease the worker learnt from the limiter's answers.
        lease: Arc<LimiterLease>,
    }

    impl Worker {
        /// Admit call `key` on two limiters.
        async fn admit(&self, key: &str) -> AdmitOutcome {
            let entries = [
                LimiterEntry { id: "x".into(), limit: 100 },
                LimiterEntry { id: "y".into(), limit: 100 },
            ];
            self.limiter.admit(key, 1, &LimiterHeld::default(), &entries, false).await
        }

        async fn release(&self, key: &str) -> ReleaseAnswer {
            self.limiter.release(&[key.to_string()]).await
        }

        fn open(&self) -> bool {
            self.metrics.limiter().breaker_open()
        }
    }

    /// A limiter served at `addr`, its store, and its binding.
    async fn limiter_at(
        net: &Counting,
        addr: &str,
    ) -> ((SocketAddr, Arc<CallStore>), Box<dyn HttpServerHandle>) {
        limiter_leased(net, addr, LimiterConfig::default()).await
    }

    /// [`limiter_at`] under `cfg`.
    async fn limiter_leased(
        net: &Counting,
        addr: &str,
        cfg: LimiterConfig,
    ) -> ((SocketAddr, Arc<CallStore>), Box<dyn HttpServerHandle>) {
        let addr: SocketAddr = addr.parse().unwrap();
        let store = Arc::new(CallStore::new(cfg, Clock::test_at(0)));
        let server = Arc::new(LimiterServer::new(store.clone(), LimiterMetrics::new()));
        ((addr, store), net.serve(addr, server).await.unwrap())
    }

    fn held(store: &CallStore) -> (i64, i64) {
        (store.held("x"), store.held("y"))
    }

    #[tokio::test(start_paused = true)]
    async fn an_unresolvable_name_boots_open_and_counts_calls_within_one_probe_period_of_resolving()
    {
        let lab = Lab::new().await;
        let w = lab.worker().await;
        assert!(w.open(), "boots open");
        assert_eq!(w.admit("c1#k").await, AdmitOutcome::NotSent, "fails open at once");
        assert_eq!(lab.sent(), 0, "no request");
        assert_eq!(
            w.metrics.limiter().failures_total(LimiterOp::Admit, LimiterFailure::BreakerOpen),
            1,
            "counted"
        );

        elapse(PROBE + PROBE / 2).await;
        assert!(w.open(), "the probe at one period found no address");
        assert_eq!(w.admit("c2#k").await, AdmitOutcome::NotSent);

        lab.names.point(NAME, lab.a.0);
        elapse(PROBE).await;
        assert!(!w.open(), "closed within one probe period of the name resolving");
        assert_eq!(w.admit("c3#k").await, AdmitOutcome::Admitted);
        assert_eq!(held(&lab.a.1), (1, 1), "the call is counted");
        assert_eq!(w.release("c3#k").await, ReleaseAnswer::Released);
        assert_eq!(held(&lab.a.1), (0, 0));
    }

    /// A worker booting open learns the limiter's lease from the health
    /// answer that closes its breaker, before any admit.
    #[tokio::test(start_paused = true)]
    async fn a_worker_booting_open_learns_the_lease_from_the_probe_that_closes_it() {
        let lab = Lab::new().await;
        let (c, _served) =
            limiter_leased(&lab.net, "10.0.0.3:8080", LimiterConfig { lease_sec: 200 }).await;
        let w = lab.worker().await;
        assert!(w.open(), "boots open");
        lab.names.point(NAME, c.0);
        elapse(PROBE).await;
        assert!(!w.open(), "the probe closed the breaker");
        assert_eq!(w.lease.current(), Duration::from_secs(200), "learnt from the health answer");
        assert_eq!(w.admit("c1#k").await, AdmitOutcome::Admitted);
        assert_eq!(w.release("c1#k").await, ReleaseAnswer::Released);
        assert_eq!(held(&c.1), (0, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn a_name_that_resolves_at_boot_starts_closed() {
        let lab = Lab::new().await;
        lab.names.point(NAME, lab.a.0);
        let w = lab.worker().await;
        assert!(!w.open());
        assert_eq!(w.metrics.limiter().breaker_transitions_total(true), 0);
        assert_eq!(w.admit("c1#k").await, AdmitOutcome::Admitted);
        assert_eq!(held(&lab.a.1), (1, 1));
        assert_eq!(lab.names.lookups.load(Ordering::SeqCst), 1, "looked up once, at boot");
        assert_eq!(w.release("c1#k").await, ReleaseAnswer::Released);
        assert_eq!(held(&lab.a.1), (0, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn a_name_that_moves_while_the_breaker_is_open_closes_it_on_the_new_address() {
        let lab = Lab::new().await;
        lab.names.point(NAME, lab.a.0);
        let w = lab.worker().await;
        assert_eq!(w.admit("c1#k").await, AdmitOutcome::Admitted);
        assert_eq!(w.release("c1#k").await, ReleaseAnswer::Released);
        assert_eq!(held(&lab.a.1), (0, 0));

        // Past the breaker window: the answers above no longer keep it closed.
        elapse(Duration::from_secs(3)).await;
        lab.net.net.apply_fault(Fault::Cut { dst: lab.a.0 });
        for n in 2..5 {
            assert_eq!(w.admit(&format!("c{n}#k")).await, AdmitOutcome::Unavailable);
        }
        settle().await;
        assert!(w.open());
        lab.names.point(NAME, lab.b.0);
        elapse(PROBE).await;
        assert!(!w.open(), "the probe looks the name up again and reaches its new address");
        assert_eq!(w.admit("c5#k").await, AdmitOutcome::Admitted);
        assert_eq!(held(&lab.b.1), (1, 1), "counted on the new address");
        assert_eq!(w.release("c5#k").await, ReleaseAnswer::Released);
        assert_eq!(held(&lab.b.1), (0, 0));
        assert_eq!(held(&lab.a.1), (0, 0), "the old address is drained");
    }

    #[tokio::test(start_paused = true)]
    async fn a_name_that_moves_after_a_failed_probe_is_looked_up_again() {
        let lab = Lab::new().await;
        lab.names.point(NAME, lab.a.0);
        let w = lab.worker().await;
        lab.net.net.apply_fault(Fault::Cut { dst: lab.a.0 });
        for n in 1..4 {
            assert_eq!(w.admit(&format!("c{n}#k")).await, AdmitOutcome::Unavailable);
        }
        settle().await;
        assert!(w.open());
        elapse(PROBE).await;
        assert!(w.open(), "the name still leads to the cut limiter");
        assert_eq!(w.metrics.limiter().failures_of(LimiterOp::Health), 1);
        lab.names.point(NAME, lab.b.0);
        elapse(PROBE).await;
        assert!(!w.open(), "the failed probe forgot the address; the next one finds the new one");
        assert_eq!(w.admit("c4#k").await, AdmitOutcome::Admitted);
        assert_eq!(held(&lab.b.1), (1, 1));
        assert_eq!(w.release("c4#k").await, ReleaseAnswer::Released);
        assert_eq!(held(&lab.b.1), (0, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn a_lookup_slower_than_the_admit_budget_still_closes_the_breaker() {
        let lab = Lab::new().await;
        lab.names.slow(Duration::from_millis(300));
        let w = lab.worker().await;
        assert!(w.open(), "unresolvable at boot");
        lab.names.point(NAME, lab.a.0);
        run_for(2 * PROBE + Duration::from_millis(20)).await;
        assert!(!w.open(), "the first probe's own lookup lands and its request closes it");
        assert_eq!(lab.names.most_in_flight.load(Ordering::SeqCst), 1, "one lookup at a time");
        assert_eq!(w.admit("c1#k").await, AdmitOutcome::Admitted);
        assert_eq!(held(&lab.a.1), (1, 1));
        assert_eq!(w.release("c1#k").await, ReleaseAnswer::Released);
        assert_eq!(held(&lab.a.1), (0, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn a_boot_lookup_landing_after_the_boot_wait_leaves_the_probe_to_look_up_afresh() {
        let lab = Lab::new().await;
        lab.names.point(NAME, lab.a.0);
        lab.names.slow(PROBE + PROBE / 2);
        let w = lab.worker().await;
        assert!(w.open(), "the boot wait ended before the lookup");
        run_for(2 * PROBE + PROBE / 2 + Duration::from_millis(20)).await;
        assert!(!w.open(), "the first probe's fresh lookup lands; its request closes");
        assert_eq!(lab.names.lookups.load(Ordering::SeqCst), 2, "the boot lookup, the probe's");
        assert_eq!(w.admit("c1#k").await, AdmitOutcome::Admitted);
        assert_eq!(held(&lab.a.1), (1, 1));
        assert_eq!(w.release("c1#k").await, ReleaseAnswer::Released);
        assert_eq!(held(&lab.a.1), (0, 0));
    }

    #[tokio::test]
    async fn no_url_runs_without_a_limiter() {
        let settings = LimiterClientSettings {
            hostport: None,
            timeout: Duration::from_millis(150),
            backend: backend(),
            refresh_timeout: Duration::from_secs(2),
            release_timeout: Duration::from_secs(2),
            boot_lookup: PROBE,
        };
        let names = Arc::new(Names::default());
        let client =
            limiter_client(&settings, Arc::new(SimulatedHttpNetwork::new()), names.clone()).await;
        assert!(client.health().is_none(), "no breaker");
        let entries = [LimiterEntry { id: "x".into(), limit: 1 }];
        assert_eq!(
            client.admit("c#k", 2, &LimiterHeld::default(), &entries, false).await,
            AdmitOutcome::NotSent
        );
        assert_eq!(names.lookups.load(Ordering::SeqCst), 0);
    }
}
