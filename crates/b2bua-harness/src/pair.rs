//! `SCENARIO_HA` replays the scenarios of a [`B2buaSut`](crate::B2buaSut) on a
//! worker that has a backup: `backed` leaves the pair alone, `restarts` kills
//! the worker and starts it again at its address, empty, each time it is quiet:
//! every write applied by the backup, nothing of a turn left to send, no request
//! awaiting its answer but an INVITE that rings. `amid-restarts` restarts it
//! while requests do too. What reaches its address meanwhile waits there. The
//! parties see what they see on one worker, but for the exceptions R1 of
//! `docs/guide/ha.md` lists.

use std::cell::Cell;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use b2bua::config::B2buaConfig;
use b2bua::metrics::B2buaMetrics;
use b2bua::repl::{
    Changelog, PeerResolver, PeerSip, PullerConfig, ReplicatingCallStore, ServeConfig, SyncLevel,
    WritePath,
};
use b2bua::turn_probe::{Hold, TurnMark, TurnProbe};
use b2bua::{B2buaCore, ReplicationSetup, TurnProbes};
use call::{Call, CallModelState, Obligation, TimerScope};
use repl_net::transport::{ReplicationListener, ReplicationNetwork};
use repl_net_testkit::{Fault, SimulatedReplicationNetwork};
use sip_clock::Clock;
use sip_net::{BindUdpOpts, SignalingNetwork};
use sip_net_testkit::SimulatedSignalingNetwork;
use tokio::runtime::{Handle, RuntimeFlavor};
use tokio::sync::Notify;
use topology::{Peer, SimulatedMembership};

use crate::live_core::LiveCore;
use crate::reaped::Counted;
use crate::said_again::SaidAgain;
use crate::spawn_core::{self, Relay};
use crate::{B2buaSpawnParams, InboundPace, PacedInbound};

const WORKER: &str = "w0";
const BACKUP: &str = "w1";
/// How many times one SUT's worker restarts at most.
const RESTARTS_MAX: u64 = 200;
/// How long after a turn the worker is watched for becoming quiet.
const QUIET_WITHIN_MS: u32 = 10;
/// How long a restarted worker has to become ready.
const READY_WITHIN_MS: u32 = 10_000;

/// What `SCENARIO_HA` asks of the run.
#[derive(Clone, Copy)]
pub(crate) struct Replay {
    /// The quiet instants the worker restarts at, by their place from 1.
    first: u64,
    last: u64,
    /// Whether an instant is quiet while a request awaits its answer.
    amid: bool,
}

thread_local! {
    static ONE_WORKER: Cell<Option<&'static str>> = const { Cell::new(None) };
    static REPLAYED: Cell<Option<&'static str>> = const { Cell::new(None) };
}

/// Keeps every SUT this test starts from here on one worker under a replay
/// with a backup, for `reason`: what it asserts dies with a process, by design.
pub fn one_worker(reason: &'static str) {
    ONE_WORKER.set(Some(reason));
}

/// Replays every SUT this test starts from here under `mode`, a value of
/// `SCENARIO_HA`, whatever the environment asks.
pub fn replayed(mode: &'static str) {
    REPLAYED.set(Some(mode));
}

impl Replay {
    /// The replay the test ([`replayed`]) or else the environment asks for; none,
    /// which is the default, on one worker. A SUT one of `kept`'s conditions
    /// holds for stays on one worker, as does one of a test that declares it
    /// ([`one_worker`]); the census says why.
    pub(crate) fn asked(kept: &[(bool, &str)]) -> Option<Self> {
        let environment = std::env::var("SCENARIO_HA");
        let mode = REPLAYED.get().or(environment.as_deref().ok()).unwrap_or("off");
        let replay = Self::named(mode)?;
        let threaded = Handle::current().runtime_flavor() == RuntimeFlavor::MultiThread;
        let threaded = threaded.then_some("it runs on several threads");
        let kept = kept.iter().find_map(|(holds, why)| holds.then_some(*why)).or(threaded);
        match ONE_WORKER.get().or(kept) {
            Some(why) => {
                note(&format!("one worker: {why}"));
                None
            }
            None => {
                note("paired");
                freeze_a_running_clock();
                Some(replay)
            }
        }
    }

    fn named(mode: &str) -> Option<Self> {
        let (amid, name) = match mode.strip_prefix("amid-") {
            Some(name) => (true, name),
            None => (false, mode),
        };
        let place = name.strip_prefix("restart-").and_then(|n| n.parse().ok());
        match (name, place) {
            ("off", _) => None,
            ("backed", _) => Some(Self { first: 1, last: 0, amid }),
            ("restarts", _) => Some(Self { first: 1, last: RESTARTS_MAX, amid }),
            (_, Some(place)) => Some(Self { first: place, last: place, amid }),
            _ => {
                panic!("SCENARIO_HA is off, backed, or [amid-]restarts or -restart-<n>, not {mode}")
            }
        }
    }
}

/// Freezes the clock of a test that runs on a live one, so its quiet instants are
/// the same at every run.
fn freeze_a_running_clock() {
    let (read, started) = (tokio::time::Instant::now(), std::time::Instant::now());
    while started.elapsed() < Duration::from_micros(20) {
        std::hint::spin_loop();
    }
    if tokio::time::Instant::now() != read {
        tokio::time::pause();
    }
}

/// Adds a line and the test's name to the census `SCENARIO_HA_CENSUS` names.
fn note(line: &str) {
    use std::io::Write;
    let Some(census) = std::env::var_os("SCENARIO_HA_CENSUS") else { return };
    let mut census = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&census)
        .unwrap_or_else(|e| panic!("the census {census:?}: {e}"));
    let test = std::thread::current().name().unwrap_or("?").to_string();
    census.write_all(format!("{line}\t{test}\n").as_bytes()).expect("the census takes a line");
}

/// Places every call of the worker on the backup and tells of each turn the
/// worker takes: a call taken back is written to the backup, which is none.
struct Placing {
    turns: Arc<Notify>,
}

impl TurnProbe for Placing {
    fn reached(&self, mark: &TurnMark<'_>) -> Option<Hold> {
        if mark.node == WORKER {
            self.turns.notify_one();
        }
        None
    }

    fn unplaced_backup(&self, node: &str) -> Option<String> {
        (node == WORKER).then(|| BACKUP.to_string())
    }

    fn keeps_probe_schedule(&self) -> bool {
        true
    }
}

fn listen_of(ordinal: &str) -> SocketAddr {
    let host = if ordinal == WORKER { 1 } else { 2 };
    SocketAddr::from(([10, 9, 0, host], 9000))
}

struct Resolver;

#[async_trait]
impl PeerResolver for Resolver {
    async fn resolve(&self, peer: &Peer) -> Option<SocketAddr> {
        Some(listen_of(&peer.ordinal))
    }
}

/// The replication the worker and its backup share.
struct Fabric {
    net: SimulatedReplicationNetwork,
    clock: Clock,
}

impl Fabric {
    async fn listener(&self, ordinal: &str) -> Box<dyn ReplicationListener> {
        for _ in 0..64 {
            match self.net.listen(listen_of(ordinal)).await {
                Ok(listener) => return listener,
                Err(_) => tokio::task::yield_now().await,
            }
        }
        panic!("{ordinal}'s replication address stays bound")
    }

    async fn setup(&self, ordinal: &str, gen: u64) -> ReplicationSetup {
        let store = ReplicatingCallStore::with_changelog(
            Changelog::new(gen, self.clock.clone()),
            self.clock.clone(),
        );
        let peers = [WORKER, BACKUP].map(|o| {
            let gen = if o == ordinal { gen } else { 1 };
            let peer = Peer::new(o, o);
            if o == ordinal {
                peer.with_identity(identity(o, gen))
            } else {
                peer
            }
        });
        ReplicationSetup {
            network: Arc::new(self.net.as_node(listen_of(ordinal))),
            membership: Arc::new(SimulatedMembership::new(peers.to_vec())),
            store: Arc::new(store),
            listener: self.listener(ordinal).await,
            serve_on: None,
            addr_resolver: Arc::new(Resolver),
            incarnation_gen: gen,
            puller: PullerConfig::default(),
            serve: ServeConfig::default(),
            replica: Default::default(),
            write_path: WritePath { sync: SyncLevel::Off, ..Default::default() },
            verdict: Default::default(),
            thaw: Default::default(),
            peer_sip: PeerSip::Unknown,
        }
    }
}

fn identity(ordinal: &str, gen: u64) -> String {
    format!("{ordinal}#g{gen}")
}

/// What each incarnation of the worker is spawned from.
pub(crate) struct Recipe {
    params: B2buaSpawnParams,
    relay: Relay,
    endpoint: PacedInbound,
    pace: InboundPace,
    said: SaidAgain,
    config: Mutex<Option<B2buaConfig>>,
    fabric: Fabric,
    turns: Arc<Notify>,
    metrics: B2buaMetrics,
    backup: B2buaCore,
}

impl Recipe {
    /// A backup, and the worker's recipe under it.
    pub(crate) async fn new(
        params: B2buaSpawnParams,
        relay: Relay,
        (endpoint, pace): (PacedInbound, InboundPace),
        amid: bool,
    ) -> Self {
        let net = SimulatedReplicationNetwork::with_delay(1);
        for ordinal in [WORKER, BACKUP] {
            net.declare_endpoint(ordinal, listen_of(ordinal));
        }
        let fabric = Fabric { net, clock: params.clock.clone() };
        let turns = Arc::new(Notify::new());
        let traffic = sip_net::UdpEndpoint::traffic(&endpoint).unwrap_or_default();
        let metrics = B2buaMetrics::new().counting_in(traffic);
        let probe = TurnProbes::new(Arc::new(Placing { turns: turns.clone() }));
        let params =
            B2buaSpawnParams { turn_probe: Some(probe), metrics: Some(metrics.clone()), ..params };
        let backup = {
            let sip = SimulatedSignalingNetwork::new(1);
            let at = SocketAddr::from(([10, 9, 0, 2], 5060));
            let endpoint = sip.bind_udp(BindUdpOpts::new(at, 64)).await.expect("the backup binds");
            let mut own = params.again(fabric.setup(BACKUP, 1).await);
            own.ordinal = BACKUP.into();
            own.identity = identity(BACKUP, 1);
            own.sip_addr = at;
            own.metrics = None;
            spawn_core::spawn_core((endpoint, Vec::new()), own, None, |config| {
                config.overload_panic_elu_threshold = 1.1;
            })
        };
        let said = SaidAgain::new(amid);
        Self {
            params,
            relay,
            endpoint: endpoint.less(said.clone()),
            pace,
            said,
            config: Mutex::default(),
            fabric,
            turns,
            metrics,
            backup,
        }
    }

    /// Incarnation `gen` of the worker, ready; the first is configured by
    /// `tune`, the next as the first was.
    pub(crate) async fn spawn(&self, gen: u64, tune: impl FnOnce(&mut B2buaConfig)) -> B2buaCore {
        let mut params = self.params.again(self.fabric.setup(WORKER, gen).await);
        params.identity = identity(WORKER, gen);
        let endpoint = Box::new(self.endpoint.clone());
        let core = spawn_core::spawn_core(
            (endpoint, Vec::new()),
            params,
            Relay::clone(&self.relay),
            |config| {
                let mut kept = self.config.lock().expect("the configuration kept");
                match &*kept {
                    Some(first) => *config = first.clone(),
                    None => {
                        tune(config);
                        *kept = Some(config.clone());
                    }
                }
            },
        );
        for _ in 0..READY_WITHIN_MS {
            if core.is_ready() {
                return core;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        panic!("incarnation {gen} of the worker is not ready in {READY_WITHIN_MS} ms")
    }
}

/// The worker on a backup, restarted as `replay` asks.
pub(crate) async fn paired(
    replay: Replay,
    params: B2buaSpawnParams,
    relay: Relay,
    endpoint: (PacedInbound, InboundPace),
    tune: impl FnOnce(&mut B2buaConfig),
) -> (LiveCore, Option<Restarts>) {
    let recipe = Arc::new(Recipe::new(params, relay, endpoint, replay.amid).await);
    let first = recipe.spawn(1, tune).await;
    let live = LiveCore::new(first);
    (live.clone(), Some(Restarts::of(recipe, live, replay)))
}

/// The worker's backup, and what restarts the worker each time it is quiet,
/// until the SUT goes.
pub(crate) struct Restarts {
    task: tokio::task::JoinHandle<()>,
    recipe: Arc<Recipe>,
}

impl Drop for Restarts {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Restarts {
    pub(crate) fn of(recipe: Arc<Recipe>, live: LiveCore, replay: Replay) -> Self {
        let kept = recipe.clone();
        let task = tokio::spawn(async move {
            for place in 1..=replay.last {
                recipe.quiet_with_a_call(&live, replay.amid).await;
                if place >= replay.first {
                    recipe.kill(&live);
                    recipe.said.taking_back();
                    live.replace(recipe.spawn(place + 1, |_| {}).await);
                    settled().await;
                    recipe.said.taken_back();
                }
                recipe.pace.release();
            }
        });
        Self { task, recipe: kept }
    }

    pub(crate) fn backup_counts(&self) -> Counted {
        let backup = &self.recipe.backup;
        (backup.metrics().clone(), backup.txn_metrics().clone())
    }
}

impl Recipe {
    /// Returns once the worker is quiet with a call to lose, its inbound held.
    async fn quiet_with_a_call(&self, live: &LiveCore, amid: bool) {
        loop {
            self.turns.notified().await;
            for _ in 0..QUIET_WITHIN_MS {
                self.pace.hold();
                settled().await;
                if (amid || !self.said.awaits_a_cancelled_final()) && quiet(&live.now(), amid).await
                {
                    return;
                }
                self.pace.release();
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
    }

    /// End the worker's process: its wires die with what they carry, and each
    /// call it holds is counted no more. One it counted and lost still is: a leak.
    fn kill(&self, live: &LiveCore) {
        let core = live.now();
        note(&format!("restarted with {} call(s)", core.active_calls()));
        self.fabric.net.apply_fault(Fault::Crash { node: listen_of(WORKER) });
        let counted = core.counted_calls();
        core.abort();
        for _ in 0..counted {
            self.metrics.uncount_creation();
        }
    }
}

/// Returns once every task has run what it can at this instant.
async fn settled() {
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
}

/// Whether `core` serves a call and has nothing under way: its backup applied
/// every write, and no consult, limiter release nor, unless `amid`, request
/// waits for an answer. A call that ended is under way until the worker let it
/// go: one it never lets go stays, for the test's end to find.
async fn quiet(core: &B2buaCore, amid: bool) -> bool {
    let calls = core.live_calls_probe()().unwrap_or_default();
    !calls.is_empty()
        && calls
            .iter()
            .all(|call| call.awaited.is_empty() && call.state != CallModelState::Terminated)
        && core.unborn_calls() == 0
        && core.limiter().waiting() + core.limiter().refreshes_due() == 0
        && core.backups_caught_up()
        && (amid || (!calls.iter().any(awaits_a_prack) && core.unanswered_requests().await == 0))
        && core.queues_are_of_held_calls()
}

/// Whether a reliable provisional of `call` waits for its PRACK (RFC 3262 §3).
fn awaits_a_prack(call: &Call) -> bool {
    call.timers.iter().any(|timer| {
        matches!(&timer.key.scope, TimerScope::Obligation(Obligation::AwaitPrack { .. }))
    })
}
