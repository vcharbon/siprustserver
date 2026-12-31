//! The name lookups the calls of a recv shard share (ADR-0046 §8): one call holds a share of
//! them, counted until each lookup returns, so names that never resolve cost that call alone.
//! The refresh of a name in use never waits behind new names, and never takes their room.
//!
//! A worker's requests go to the names of their Request-URIs, on a resolver whose lookups of
//! the names made stuck never return; every name leads to the callee.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use sip_clock::Clock;
use sip_message::CustomParser;
use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint};
use sip_net_testkit::SimulatedSignalingNetwork;
use sip_proxy::registry::static_reg::StaticWorkerRegistry;
use sip_proxy::registry::WorkerEntry;
use sip_proxy::resolver::{HostResolver, ResolverConfig};
use sip_proxy::{ForwardAllStrategy, ProxyAddr, ProxyCoreBuilder, ProxyMetrics};
use sip_txn::IdGen;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::{sleep, sleep_until, Instant};

use crate::common::call_end::{answered_at_callee, request_of};

const PROXY: &str = "10.0.0.1:5060";
const WORKER: &str = "10.0.0.2:5070";
const CALLEE: &str = "192.0.2.30:5060";

/// A name whose lookup takes [`SLOW`].
const SLOW_NAME: &str = "slow.example";
const SLOW: Duration = Duration::from_secs(1);

/// The lookups one call holds at most.
const SHARE: usize = 4;

/// A pause after which the simulated network, the shard and the lookups that return have
/// nothing left to do.
const SETTLE: Duration = Duration::from_millis(20);

fn addr(s: &str) -> SocketAddr {
    s.parse().expect("an address")
}

/// Leads every name to [`CALLEE`]; the lookup of a stuck one returns once freed.
#[derive(Default)]
struct Scripted {
    stuck: Mutex<HashSet<String>>,
    freed: Notify,
    held: AtomicUsize,
    asked: Mutex<Vec<String>>,
}

#[async_trait]
impl HostResolver for Scripted {
    async fn resolve(&self, host: &str, _port: u16, _deadline: Instant) -> Vec<SocketAddr> {
        self.asked.lock().unwrap().push(host.to_string());
        if host == SLOW_NAME {
            sleep(SLOW).await;
        }
        let is_stuck = self.stuck.lock().unwrap().contains(host);
        if is_stuck {
            self.held.fetch_add(1, Ordering::SeqCst);
            self.freed.notified().await;
            self.held.fetch_sub(1, Ordering::SeqCst);
        }
        vec![addr(CALLEE)]
    }
}

impl Scripted {
    /// The lookups of `names` never return from now on.
    fn stick(&self, names: &[String]) {
        self.stuck.lock().unwrap().extend(names.iter().cloned());
    }

    /// Every lookup that is stuck returns.
    async fn free(&self) {
        self.stuck.lock().unwrap().clear();
        self.freed.notify_waiters();
        sleep(SETTLE).await;
    }

    /// The lookups that are stuck now.
    fn held(&self) -> usize {
        self.held.load(Ordering::SeqCst)
    }

    /// How many times `name` was looked up.
    fn lookups_of(&self, name: &str) -> usize {
        self.asked.lock().unwrap().iter().filter(|asked| *asked == name).count()
    }
}

struct Rig {
    task: JoinHandle<()>,
    metrics: Arc<ProxyMetrics>,
    resolver: Arc<Scripted>,
    worker: Box<dyn UdpEndpoint>,
    callee: Box<dyn UdpEndpoint>,
    sent: AtomicUsize,
}

impl Rig {
    async fn new(cfg: ResolverConfig) -> Rig {
        let net = SimulatedSignalingNetwork::new(1);
        let bind = |at| net.bind_udp(BindUdpOpts::new(addr(at), 1024));
        let endpoint = bind(PROXY).await.expect("bind the proxy");
        let worker = bind(WORKER).await.expect("bind the worker");
        let callee = bind(CALLEE).await.expect("bind the callee");
        let metrics = Arc::new(ProxyMetrics::new());
        let resolver = Arc::new(Scripted::default());
        let at_worker = ProxyAddr::from(addr(WORKER));
        let core = ProxyCoreBuilder::new(
            ProxyAddr::from(addr(PROXY)),
            Arc::new(ForwardAllStrategy::new(at_worker.clone())),
            Arc::new(StaticWorkerRegistry::from_entries(vec![WorkerEntry::alive("w1", at_worker)])),
            Arc::new(IdGen::seeded(0x46)),
            CustomParser::new(),
        )
        .clock(Clock::test_at(0))
        .metrics(metrics.clone())
        .resolver(resolver.clone())
        .resolver_config(cfg)
        .build(endpoint);
        let task = tokio::spawn(core.run());
        Rig { task, metrics, resolver, worker, callee, sent: AtomicUsize::new(0) }
    }

    /// The worker sends a request of `call` to `name`, a transaction of its own.
    async fn send(&self, call: &str, name: &str) {
        let n = self.sent.fetch_add(1, Ordering::Relaxed) + 1;
        let request = format!(
            "MESSAGE sip:bob@{name} SIP/2.0\r\n\
             Via: SIP/2.0/UDP {WORKER};branch=z9hG4bK-{n}\r\n\
             Max-Forwards: 70\r\n\
             From: <sip:alice@192.0.2.20>;tag=alice-tag\r\n\
             To: <sip:bob@{name}>\r\n\
             Call-ID: {call}\r\n\
             CSeq: {n} MESSAGE\r\n\
             Content-Length: 0\r\n\r\n"
        );
        self.worker.send_to(request.as_bytes(), addr(PROXY)).await.expect("sent");
        sleep(SETTLE).await;
    }

    /// The requests the callee received since the last read, by Call-ID.
    fn arrived(&self) -> Vec<String> {
        std::iter::from_fn(|| self.callee.try_recv())
            .map(|p| request_of(&p.raw).call_id().as_str().to_string())
            .collect()
    }

    /// A request of `call` to `name` reaches the callee, whose 200 reaches the worker.
    async fn serves(&self, call: &str, name: &str) {
        self.send(call, name).await;
        let forward = self.callee.try_recv().unwrap_or_else(|| panic!("{call} reaches {name}"));
        assert_eq!(request_of(&forward.raw).call_id().as_str(), call);
        answered_at_callee(self.worker.as_ref(), self.callee.as_ref(), &forward.raw, 200, "OK")
            .await;
    }

    fn past_share(&self) -> u64 {
        self.metrics.named_send_count("dropped_call_share")
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn names(prefix: &str, count: usize) -> Vec<String> {
    (0..count).map(|n| format!("{prefix}{n}.example")).collect()
}

/// A call that sends to 80 names whose lookups never return holds its share of them: another
/// call's name resolves. A lookup past its 2 s bound still counts, and one that returned does
/// not.
#[tokio::test(start_paused = true)]
async fn a_call_holding_its_share_of_the_lookups_leaves_the_others_theirs() {
    let rig = Rig::new(ResolverConfig::default()).await;
    let stuck = names("stuck", 80);
    rig.resolver.stick(&stuck);
    for name in &stuck {
        rig.send("greedy", name).await;
    }
    rig.serves("other", "other.example").await;
    assert_eq!(rig.resolver.held(), SHARE);
    assert_eq!(rig.past_share(), 76, "each request past the share is counted apart");

    sleep(Duration::from_secs(3)).await;
    rig.send("greedy", "late.example").await;
    assert_eq!(rig.arrived(), [""; 0], "the lookups past their bound still count");
    assert_eq!(rig.past_share(), 77);

    rig.resolver.free().await;
    rig.serves("greedy", "late.example").await;
}

/// The name two calls use, looked up first for the call that then holds every lookup there is,
/// is refreshed before its entry expires: the other call goes on reaching it.
#[tokio::test(start_paused = true)]
async fn a_name_in_use_stays_fresh_while_a_call_holds_every_lookup() {
    let rig = Rig::new(ResolverConfig { max_in_flight: SHARE, ..Default::default() }).await;
    let began = Instant::now();
    for call in ["greedy", "greedy", "other"] {
        rig.serves(call, "shared.example").await;
    }
    sleep_until(began + Duration::from_secs(50)).await;
    let stuck = names("stuck", SHARE);
    rig.resolver.stick(&stuck);
    for name in &stuck {
        rig.send("greedy", name).await;
    }
    assert_eq!(rig.resolver.held(), SHARE, "no new name can be looked up");

    sleep_until(began + Duration::from_secs(61)).await;
    rig.serves("other", "shared.example").await;
    assert_eq!(rig.resolver.lookups_of("shared.example"), 2, "the first, and its refresh");
}

/// The refreshes of six names in use, more than the lookups new names are given, never return:
/// a new name resolves.
#[tokio::test(start_paused = true)]
async fn refreshes_that_never_return_leave_the_new_names_their_lookups() {
    let rig = Rig::new(ResolverConfig { max_in_flight: SHARE, ..Default::default() }).await;
    let began = Instant::now();
    let used = names("used", 6);
    for name in &used {
        rig.serves(name, name).await;
        rig.serves(name, name).await;
    }
    rig.resolver.stick(&used);
    sleep_until(began + Duration::from_secs(56)).await;
    rig.serves("other", "other.example").await;
    assert_eq!(rig.resolver.held(), 6, "each name in use is being refreshed");
}

/// The refreshes of the names one call alone uses are lookups it holds: six of them that never
/// return take no more than its share.
#[tokio::test(start_paused = true)]
async fn the_names_a_call_alone_uses_are_refreshed_within_its_share() {
    let rig = Rig::new(ResolverConfig::default()).await;
    let began = Instant::now();
    let used = names("used", 6);
    for name in &used {
        rig.serves("greedy", name).await;
        rig.serves("greedy", name).await;
    }
    rig.resolver.stick(&used);
    sleep_until(began + Duration::from_secs(56)).await;
    assert_eq!(rig.resolver.held(), SHARE);
}

/// A call sends 40 requests to a name being looked up, more than wait on one name: another
/// call's request to it waits too, and leaves once the name resolves.
#[tokio::test(start_paused = true)]
async fn one_call_never_fills_the_wait_on_a_name() {
    let rig = Rig::new(ResolverConfig::default()).await;
    for _ in 0..40 {
        rig.send("greedy", SLOW_NAME).await;
    }
    rig.send("other", SLOW_NAME).await;
    sleep(SLOW).await;
    let arrived = rig.arrived();
    assert_eq!(arrived.iter().filter(|call| *call == "other").count(), 1, "{arrived:?}");
    assert_eq!(rig.resolver.lookups_of(SLOW_NAME), 1, "one lookup for all of them");
}
