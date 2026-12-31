//! A poll stuck in a call's turn, end to end, in a child process the watchdog
//! ends: real threads, the real clock, the runtime the worker binaries run on
//! and the process's watchdog at a 200 ms threshold, wired as
//! `RunnerBase::spawn` wires it. The child stands up a primary and its backup
//! on simulated fabrics, or the backup on a runtime of its own over loopback
//! sockets, places a call, and spins one turn of it on the CPU inside a
//! service rule; the parent reads the child's exit code and what it printed.

use std::future::pending;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use b2bua::cdr::{BufferedCdrWriter, CdrWriter, InMemoryCdrWriter};
use b2bua::config::B2buaConfig;
use b2bua::decision::ScriptedDecisionEngine;
use b2bua::initial_invite::build_initial_call;
use b2bua::limiter::NoopLimiter;
use b2bua::metrics::B2buaMetrics;
use b2bua::repl::{FnPeerResolver, PullerConfig, ReplicatingCallStore, ServeConfig};
use b2bua::rules::{
    Match, RuleAction, RuleCall, RuleContext, RuleDefinition, RuleHandleResult, ServiceDef,
    ServiceSeed, SERVICE_LAYER,
};
use b2bua::store::{CallStore, PartitionRole};
use b2bua::{B2buaCore, B2buaDeps, CallEvent, ReplicationSetup};
use poll_watchdog::Watchdog;
use repl_net::transport::{RealReplicationNetwork, ReplicationListener, ReplicationNetwork};
use repl_net_testkit::SimulatedReplicationNetwork;
use sip_clock::Clock;
use sip_message::parser::custom::CustomParser;
use sip_message::{SipMessage, SipParser};
use sip_net::{BindUdpOpts, RealSignalingNetwork, SignalingNetwork, UdpEndpoint};
use sip_net_testkit::SimulatedSignalingNetwork;
use sip_txn::IdGen;
use topology::{Peer, SimulatedMembership};

use super::*;
use crate::shutdown::serve_until_stop;

/// Set in the child's environment, naming its [`Spin`]: the child test runs
/// only there.
const CHILD: &str = "POLL_WATCHDOG_CHILD";
/// Set in the child's environment: the workers of its runtime, one in some
/// cases, which no process of the product runs on.
const WORKERS: &str = "POLL_WATCHDOG_WORKERS";
/// Set in the child's environment: the hard exit bound, in place of the
/// stuck exit's.
const HARD_EXIT_MS: &str = "POLL_WATCHDOG_HARD_EXIT_MS";
/// The stuck threshold the child's watchdog runs at.
const THRESHOLD: Duration = Duration::from_millis(200);
/// How long the child waits for an event of the pair: far past any delay a
/// loaded box adds, and never waited out by a passing run.
const EVENT_WITHIN: Duration = Duration::from_secs(30);
/// How long the child lets what the turn would send ride a few more polls
/// before it reads what the caller heard: a message later than this is not
/// seen, so `caller_heard=0` can miss a leak on a loaded box, never invent one.
const LAST_POLLS: Duration = Duration::from_millis(100);
/// The bounds of the child worker's exit: the discharge returns as soon as
/// the backup applied it, so a passing run never waits them out.
const CHILD_BOUNDS: DrainBounds = DrainBounds {
    grace: Duration::from_secs(1),
    accept: Duration::ZERO,
    floor: Duration::from_millis(100),
    release_flush: Duration::from_secs(10),
    cdr_flush: Duration::from_millis(100),
    head_read: Duration::from_millis(100),
};
/// The hard exit bound of the case whose turn leaves the CPU: past the
/// pair's every wait.
const THEN_REJECT_EXIT: Duration = Duration::from_secs(60);
/// How long the parent waits for the child: past its hard exit.
const CHILD_BUDGET: Duration = Duration::from_secs(90);
/// The line the child prints once the backup holds no copy of the call.
const BACKUP_GONE: &str = "backup copy gone";
/// The topic of the internal event whose turn spins.
const SPIN_TOPIC: &str = "spin";
/// The topic of the internal event queued behind it, whose turn rejects the
/// caller.
const REJECT_TOPIC: &str = "reject";

const W0_SIP: SocketAddr = addr([127, 0, 0, 2], 5080);
const W1_SIP: SocketAddr = addr([127, 0, 0, 4], 5080);
const W0_REPL: SocketAddr = addr([127, 0, 0, 2], 9600);
const W1_REPL: SocketAddr = addr([127, 0, 0, 4], 9600);
const CALLER_AT: SocketAddr = addr([10, 0, 0, 9], 5060);
const CALLEE_AT: SocketAddr = addr([127, 0, 0, 3], 5090);
/// Where a worker on real sockets binds: loopback, an ephemeral port.
const LOOPBACK: SocketAddr = addr([127, 0, 0, 1], 0);
/// The records queued to the CDR drainer just before the turn spins: far
/// more than it writes on one coop budget.
const CDR_BURST: usize = 3000;
/// The CDR buffer's depth: the burst and the discharge's record fit.
const CDR_QUEUE: usize = 4096;
/// The hard exit bound of the CDR drainer's case: the stuck exit of a passing
/// run ends long before it.
const CDR_CASE_HARD_EXIT: Duration = Duration::from_secs(5);
/// The runs the CDR drainer's case takes at most until one starts with no
/// task queued on any worker: the drainer was then in its worker's deferred
/// list, not stealable. A run with a task queued tests nothing.
const CDR_CASE_RUNS: usize = 3;
/// The pair's `Noop` period: short, so the only-worker case hears several
/// within its hard exit bound.
const NOOP_PERIOD: Duration = Duration::from_millis(100);
/// The hard exit bound of the only-worker case: past several `Noop`
/// periods.
const ONLY_WORKER_HARD_EXIT: Duration = Duration::from_millis(600);
/// The line the backup apart prints once it heard `w0`'s stream during the
/// spin, the router's age stated past one `Noop` period.
const STREAM_TALKS: &str = "the backup hears w0's stream during the spin";
/// The line the spinning rule prints when it lets the held workers go, then
/// the count of tasks queued on the runtime.
const SPINNING_ON_THE_FREE_WORKER: &str = "spinning on the worker left free: queued=";

const fn addr(ip: [u8; 4], port: u16) -> SocketAddr {
    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3])), port)
}

/// How the spinning turn behaves.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Spin {
    /// It never leaves the CPU.
    ForEver,
    /// It leaves the CPU once it spent three thresholds, then rejects the
    /// caller and ends the call.
    ThenReject,
    /// It never leaves the CPU, on the worker whose last poll of the CDR
    /// drainer ended on that task's coop budget, a burst of records queued,
    /// the other workers free. The backup runs on a runtime of its own over
    /// loopback sockets, as a process of its own would, so no task of it
    /// waits on the spinning worker.
    BehindACdrYield,
    /// It never leaves the CPU, on the runtime's only worker; `w0` serves
    /// its changelog from the replication thread, its backup apart on real
    /// sockets as for [`Spin::BehindACdrYield`].
    OnlyWorkerApart,
}

impl Spin {
    fn name(self) -> &'static str {
        match self {
            Spin::ForEver => "for-ever",
            Spin::ThenReject => "then-reject",
            Spin::BehindACdrYield => "behind-a-cdr-yield",
            Spin::OnlyWorkerApart => "only-worker-apart",
        }
    }

    fn from_env() -> Option<Spin> {
        match std::env::var(CHILD).ok()?.as_str() {
            "for-ever" => Some(Spin::ForEver),
            "then-reject" => Some(Spin::ThenReject),
            "behind-a-cdr-yield" => Some(Spin::BehindACdrYield),
            "only-worker-apart" => Some(Spin::OnlyWorkerApart),
            _ => None,
        }
    }

    fn for_ever(self) -> bool {
        self != Spin::ThenReject
    }

    /// Whether the backup runs apart, on real sockets.
    fn apart(self) -> bool {
        matches!(self, Spin::BehindACdrYield | Spin::OnlyWorkerApart)
    }
}

/// Run this binary's child test with `spin`, `workers` runtime workers and a
/// hard exit bound of `hard_exit` when stated, and return what it did.
fn run_child(spin: Spin, workers: usize, hard_exit: Option<Duration>) -> Output {
    let exe = std::env::current_exe().expect("the test binary");
    let mut command = Command::new(exe);
    command
        .args(["shutdown::stuck::child_tests::child", "--exact", "--ignored", "--nocapture"])
        .env(CHILD, spin.name())
        .env(WORKERS, workers.to_string())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(bound) = hard_exit {
        command.env(HARD_EXIT_MS, bound.as_millis().to_string());
    }
    let mut child = command.spawn().expect("the child starts");
    let stdout = read_apart(child.stdout.take().expect("a piped stdout"));
    let stderr = read_apart(child.stderr.take().expect("a piped stderr"));
    let started = Instant::now();
    let mut outlived = false;
    let status = loop {
        if let Some(status) = child.try_wait().expect("the child's status reads") {
            break status;
        }
        if !outlived && started.elapsed() > CHILD_BUDGET {
            outlived = true;
            let _ = child.kill();
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let read = |pipe: JoinHandle<Vec<u8>>| pipe.join().expect("the child's output reads");
    let out = Output { status, stdout: read(stdout), stderr: read(stderr) };
    assert!(!outlived, "the child outlived {CHILD_BUDGET:?}: {}", text(&out));
    out
}

/// `pipe` read to its end on a thread of its own, so a child that writes more
/// than a pipe holds never waits on its reader to exit.
fn read_apart(mut pipe: impl Read + Send + 'static) -> JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        pipe.read_to_end(&mut bytes).expect("the child's output reads");
        bytes
    })
}

fn text(out: &Output) -> String {
    format!(
        "--- stdout\n{}\n--- stderr\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// The watchdog's line: the stuck poll's task, its thread, its CPU and its
/// call.
fn watchdog_line(all: &str) -> &str {
    all.lines().find(|l| l.contains("a poll is stuck on the CPU")).unwrap_or("")
}

/// A call's turn spinning on the CPU ends the process with the watchdog's
/// code, after the call's discharge reached the backup: its copy there is
/// deleted, so no takeover runs the turn's input again.
#[test]
fn a_call_turn_spinning_for_ever_ends_the_process_and_its_discharge_reaches_the_backup() {
    let out = run_child(Spin::ForEver, 4, None);
    let all = text(&out);
    assert_eq!(out.status.code(), Some(i32::from(poll_watchdog::EXIT_CODE)), "{all}");
    let line = watchdog_line(&all);
    for field in ["task=", "thread=", "cpu_ms=", "call_ref=\"w0|spin@10.0.0.9|alicetag\""] {
        assert!(line.contains(field), "the watchdog's line names {field}: {all}");
    }
    assert!(all.contains("discharge=\"backup_applied\""), "the discharge's outcome: {all}");
    assert!(all.contains(BACKUP_GONE), "the backup's copy is deleted: {all}");
    assert!(all.contains("cdrs=1"), "one CDR, the discharge's: {all}");
    assert!(all.contains("caller_heard=0"), "nothing reaches the caller: {all}");
}

/// The stuck thread is the runtime's only worker: nothing else of the
/// process runs, and the watchdog thread ends it at its bound.
#[test]
fn a_call_turn_spinning_on_the_only_worker_ends_the_process_at_the_hard_bound() {
    let out = run_child(Spin::ForEver, 1, Some(Duration::from_millis(200)));
    let all = text(&out);
    assert_eq!(out.status.code(), Some(i32::from(poll_watchdog::EXIT_CODE)), "{all}");
    assert!(all.contains("did not exit within 200 ms"), "the hard exit's line: {all}");
}

/// A turn slow but finite: read stuck, its call discharged, then it leaves
/// the CPU with a rejection and a teardown, an event that rejects the caller
/// queued behind it. Neither lands: the call has one CDR, the discharge's,
/// and the caller hears nothing.
#[test]
fn a_slow_turn_that_resumes_after_the_discharge_lands_nothing() {
    let out = run_child(Spin::ThenReject, 4, Some(THEN_REJECT_EXIT));
    let all = text(&out);
    assert_eq!(out.status.code(), Some(i32::from(poll_watchdog::EXIT_CODE)), "{all}");
    assert!(all.contains("discharge=\"backup_applied\""), "the discharge's outcome: {all}");
    assert!(all.contains("the spinning turn returned"), "the turn left the CPU: {all}");
    assert!(all.contains("cdrs=1"), "one CDR, the discharge's: {all}");
    assert!(all.contains("caller_heard=0"), "the turn's 480 never leaves: {all}");
}

/// A turn spinning for ever on the worker whose last poll of the CDR drainer
/// ended on its coop budget, a burst of records queued, the other workers
/// free: the stuck exit still writes the discharge's record and closes the
/// CDR sink, and exits by its own path, not by the watchdog's hard bound. A
/// yielded task waits in its worker's deferred list, which no other worker
/// takes from.
#[test]
fn a_call_turn_spinning_where_the_cdr_drainer_yielded_still_writes_the_discharge_record() {
    let mut runs = 0;
    let (out, all) = loop {
        runs += 1;
        let out = run_child(Spin::BehindACdrYield, 4, Some(CDR_CASE_HARD_EXIT));
        let all = text(&out);
        let none_queued = all.contains(&format!("{SPINNING_ON_THE_FREE_WORKER}0\n"));
        if none_queued || runs == CDR_CASE_RUNS {
            break (out, all);
        }
    };
    assert_eq!(out.status.code(), Some(i32::from(poll_watchdog::EXIT_CODE)), "{all}");
    assert!(all.contains(SPINNING_ON_THE_FREE_WORKER), "the turn spun as set up: {all}");
    assert!(all.contains("discharge=\"backup_applied\""), "the discharge's outcome: {all}");
    assert!(!all.contains("did not exit within"), "the stuck exit, not the hard bound: {all}");
    assert!(all.contains("discharge_cdr=true"), "the discharge's CDR is written: {all}");
}

/// The turn spins on the only worker of the runtime, which also runs the
/// router: the changelog server, on the replication thread, keeps sending
/// its `Noop`s, which the backup apart reads with the router's age past the
/// `Noop` period, until the watchdog's hard bound ends the process.
#[test]
fn a_call_turn_spinning_on_the_only_worker_leaves_the_changelog_stream_talking() {
    let out = run_child(Spin::OnlyWorkerApart, 1, Some(ONLY_WORKER_HARD_EXIT));
    let all = text(&out);
    assert_eq!(out.status.code(), Some(i32::from(poll_watchdog::EXIT_CODE)), "{all}");
    assert!(all.contains(STREAM_TALKS), "the backup heard the stream during the spin: {all}");
}

/// Whether the spinning rule has returned.
static RETURNED: AtomicBool = AtomicBool::new(false);
/// While set, the workers [`Pair::burst_on_one_worker`] holds stay held.
static HOLD: AtomicBool = AtomicBool::new(false);
/// How many workers [`Pair::burst_on_one_worker`] holds.
static HELD: AtomicUsize = AtomicUsize::new(0);

/// The child: a primary `w0` and its backup `w1`, a ringing call on `w0`,
/// then one turn of it spun on the CPU by a service rule. The process leaves
/// through `std::process::exit`, by the stuck exit or the hard bound.
#[test]
#[ignore = "the child process of the stuck-poll tests, run by them"]
fn child() {
    let Some(spin) = Spin::from_env() else { return };
    let log = observe::init_production("stuck-child").expect("the log writer starts");
    let watchdog = Watchdog::process();
    crate::threads::start().expect("the runtime threads start");
    let workers = std::env::var(WORKERS).expect("the parent states it").parse().expect("a count");
    let runtime = poll_watchdog::runtime::runtime_of(workers).expect("the runtime builds");
    let code = runtime.block_on(async {
        let pair = Pair::start(spin).await;
        let call_ref = pair.ringing_call().await;
        watch_core(watchdog, &pair.w0, THRESHOLD, CHILD_BOUNDS).expect("the watchdog starts");
        if let Some(ms) = std::env::var(HARD_EXIT_MS).ok().and_then(|v| v.parse().ok()) {
            watchdog.exit_after(Duration::from_millis(ms));
        }
        let backup_gone = tokio::spawn(report_backup_gone(pair.w1_store.clone(), call_ref.clone()));
        if let Some(backup) = &pair.w1_runtime {
            backup.spawn(report_stream_talks(pair.w1.clone()));
        }
        pair.burst_on_one_worker().await;
        pair.post(&call_ref, SPIN_TOPIC);
        if spin == Spin::ThenReject {
            pair.post(&call_ref, REJECT_TOPIC);
        }
        let (bounds, exit) = (CHILD_BOUNDS, Duration::from_secs(30));
        let code =
            serve_until_stop(&pair.w0, "child", bounds, exit, watchdog, pending(), pending()).await;
        if spin == Spin::ThenReject {
            let returned = |_: &Pair| RETURNED.load(Ordering::SeqCst);
            pair.until_within(EVENT_WITHIN, "the spinning turn returned", returned).await;
            println!("the spinning turn returned");
        }
        let _ = tokio::time::timeout(EVENT_WITHIN, backup_gone).await;
        tokio::time::sleep(LAST_POLLS).await;
        let records = pair.w0_cdrs.read_all().await;
        let cdrs = records.len();
        let discharge_cdr = records.iter().any(|r| r.call_ref == call_ref);
        let mut caller_heard = 0;
        while pair.caller.try_recv().is_some() {
            caller_heard += 1;
        }
        println!("cdrs={cdrs} caller_heard={caller_heard} discharge_cdr={discharge_cdr}");
        code
    });
    drop(log);
    let _ = std::io::stdout().flush();
    let code = if code == ExitCode::from(poll_watchdog::EXIT_CODE) {
        i32::from(poll_watchdog::EXIT_CODE)
    } else {
        1
    };
    std::process::exit(code);
}

/// Print [`BACKUP_GONE`] once `store` no longer holds `call_ref`'s copy.
async fn report_backup_gone(store: Arc<ReplicatingCallStore>, call_ref: String) {
    loop {
        let held = store.get_call(PartitionRole::Backup, "w0", &call_ref).await;
        if matches!(held, Ok(None)) {
            println!("{BACKUP_GONE}: {call_ref}");
            let _ = std::io::stdout().flush();
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Print [`STREAM_TALKS`] once `w1` hears `w0`'s stream past one `Noop`
/// period from now, stating a router age past that period. Runs on the
/// backup's own runtime.
async fn report_stream_talks(w1: Arc<B2buaCore>) {
    let period = NOOP_PERIOD;
    let since = tokio::time::Instant::now() + period;
    loop {
        let streams = w1.supervisor().expect("w1 pulls w0");
        let age = streams.peer_router_age("w0").unwrap_or_default();
        if streams.heard_from_since("w0", since) && age > period {
            println!("{STREAM_TALKS}: router_age_ms={}", age.as_millis());
            let _ = std::io::stdout().flush();
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// The service whose rule spins on [`SPIN_TOPIC`] as the child's [`Spin`]
/// says.
fn spin_service() -> ServiceDef {
    fn rule(id: &'static str, topic: &'static str, handle: Handle) -> RuleDefinition {
        RuleDefinition {
            id,
            layer: SERVICE_LAYER,
            overrides: &[],
            matcher: Match::internal_event().topic(topic),
            handle,
            machine: None,
            active_states: &[],
            transitions: &[],
            effects: &[],
            teardown: false,
        }
    }
    fn rules() -> Vec<RuleDefinition> {
        vec![rule("spin", SPIN_TOPIC, spin), rule("reject", REJECT_TOPIC, |_| Some(reject()))]
    }
    fn init(_call: &RuleCall) -> Option<ServiceSeed> {
        None
    }
    ServiceDef { id: "spin", init, rules }
}

type Handle = fn(&RuleContext) -> Option<RuleHandleResult>;

/// The spinning rule: for ever, or until its thread spent three thresholds
/// of CPU, then [`reject`].
fn spin(_ctx: &RuleContext) -> Option<RuleHandleResult> {
    if HOLD.swap(false, Ordering::SeqCst) {
        let metrics = tokio::runtime::Handle::current().metrics();
        let local: usize =
            (0..metrics.num_workers()).map(|w| metrics.worker_local_queue_depth(w)).sum();
        let queued = local + metrics.global_queue_depth();
        println!("{SPINNING_ON_THE_FREE_WORKER}{queued}");
    }
    let tid = poll_watchdog::schedstat::own_tid().expect("this thread's id");
    let cpu = || poll_watchdog::schedstat::cpu(tid).expect("this thread's CPU time");
    let from = cpu();
    while Spin::from_env().is_some_and(Spin::for_ever) || cpu() < from + THRESHOLD * 3 {
        std::hint::spin_loop();
    }
    RETURNED.store(true, Ordering::SeqCst);
    Some(reject())
}

/// A 480 to the caller and the call's end.
fn reject() -> RuleHandleResult {
    RuleHandleResult::new(vec![
        RuleAction::RespondToALeg {
            status: 480,
            reason: "Temporarily Unavailable".into(),
            header_updates: vec![],
            contacts: vec![],
        },
        RuleAction::BeginTermination {
            reason: Some("spin".into()),
            cause: call::TerminationCause::Timeout(call::TimeoutKind::Setup),
            by_leg: None,
        },
    ])
}

struct Pair {
    w0: B2buaCore,
    w0_cdrs: InMemoryCdrWriter,
    /// The buffer before `w0_cdrs` of [`Spin::BehindACdrYield`].
    w0_buffer: Option<BufferedCdrWriter>,
    w1: Arc<B2buaCore>,
    w1_store: Arc<ReplicatingCallStore>,
    /// The backup's own runtime, when it runs apart.
    w1_runtime: Option<tokio::runtime::Handle>,
    caller: Box<dyn UdpEndpoint>,
    _callee: Box<dyn UdpEndpoint>,
}

impl Pair {
    /// The pair on simulated fabrics, or for a [`Spin::apart`] the backup
    /// apart on real sockets; for [`Spin::BehindACdrYield`] `w0`'s records
    /// behind a buffer, for [`Spin::OnlyWorkerApart`] its changelog served
    /// from the replication thread.
    async fn start(spin: Spin) -> Pair {
        let clock = Clock::test_at(0);
        let sip = SimulatedSignalingNetwork::new(1);
        let membership = Arc::new(SimulatedMembership::new(Vec::new()));
        let caller = sip.bind_udp(BindUdpOpts::new(CALLER_AT, 64)).await.expect("caller binds");
        let callee = sip.bind_udp(BindUdpOpts::new(CALLEE_AT, 64)).await.expect("callee binds");
        let parts = Parts { membership: membership.clone(), clock };
        let w0_cdrs = InMemoryCdrWriter::new();
        let w0_buffer = (spin == Spin::BehindACdrYield).then(|| {
            crate::buffered_cdr_writer(Arc::new(w0_cdrs.clone()), CDR_QUEUE, B2buaMetrics::new())
        });
        let w0_cdr: Arc<dyn CdrWriter> = match &w0_buffer {
            Some(buffer) => Arc::new(buffer.clone()),
            None => Arc::new(w0_cdrs.clone()),
        };
        let w0_sip = sip.bind_udp(BindUdpOpts::new(W0_SIP, 256)).await.expect("binds");
        let ((w0, _), (w1, w1_store), w1_runtime) = if spin.apart() {
            let network: Arc<dyn ReplicationNetwork> = Arc::new(RealReplicationNetwork::new());
            let serve_on = (spin == Spin::OnlyWorkerApart).then(crate::threads::repl);
            let listening = network.clone();
            let listener = match &serve_on {
                Some(repl) => repl.spawn(async move { listening.listen(LOOPBACK).await }).await,
                None => Ok(listening.listen(LOOPBACK).await),
            };
            let listener = listener.expect("the listen runs").expect("w0 listens");
            let w0_repl = listener.local_addr();
            let (w1, w1_store, w1_repl, w1_runtime) =
                parts.clone().backup_apart(network.clone(), w0_repl);
            let repl = [w0_repl, w1_repl];
            let wiring = Wiring { endpoint: w0_sip, network, listener, repl, serve_on };
            (parts.node("w0", wiring, w0_cdr), (w1, w1_store), Some(w1_runtime))
        } else {
            let network: Arc<dyn ReplicationNetwork> =
                Arc::new(SimulatedReplicationNetwork::with_delay(1));
            let w0_listener = network.listen(W0_REPL).await.expect("w0 listens");
            let w1_listener = network.listen(W1_REPL).await.expect("w1 listens");
            let w1_sip = sip.bind_udp(BindUdpOpts::new(W1_SIP, 256)).await.expect("binds");
            let repl = [W0_REPL, W1_REPL];
            let (w0_network, serve_on) = (network.clone(), None);
            let w0 = Wiring {
                endpoint: w0_sip,
                network: w0_network,
                listener: w0_listener,
                repl,
                serve_on,
            };
            let w1 =
                Wiring { endpoint: w1_sip, network, listener: w1_listener, repl, serve_on: None };
            let (w1, w1_store) = parts.node("w1", w1, Arc::new(InMemoryCdrWriter::new()));
            (parts.node("w0", w0, w0_cdr), (Arc::new(w1), w1_store), None)
        };
        for ordinal in ["w0", "w1"] {
            membership.add(Peer::new(ordinal, ordinal).with_identity(identity(ordinal)));
        }
        let (_callee, w0_cdrs) = (callee, w0_cdrs);
        let pair = Pair { w0, w0_cdrs, w0_buffer, w1, w1_store, w1_runtime, caller, _callee };
        pair.until("both workers bootstrapped", |p| {
            [&p.w0, p.w1.as_ref()]
                .iter()
                .all(|w| w.supervisor().is_some_and(|s| s.all_bootstrapped()))
        })
        .await;
        tracing::info!(spin = spin.name(), "the pair is up");
        pair
    }

    /// Hold every worker of the runtime but one, the held ones asleep in a
    /// poll so the watchdog reads no CPU spent, then queue [`CDR_BURST`]
    /// records to `w0`'s buffer from a task on the free worker: the drainer,
    /// woken there, writes them until its coop budget is spent and yields on
    /// that worker, which the spinning turn takes next. The turn lets the
    /// held workers go.
    async fn burst_on_one_worker(&self) {
        let Some(buffer) = self.w0_buffer.clone() else { return };
        let workers = tokio::runtime::Handle::current().metrics().num_workers();
        HOLD.store(true, Ordering::SeqCst);
        for _ in 1..workers {
            tokio::spawn(async {
                HELD.fetch_add(1, Ordering::SeqCst);
                while HOLD.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(1));
                }
            });
        }
        self.until("every worker but one held", |_| HELD.load(Ordering::SeqCst) == workers - 1)
            .await;
        let call = a_call();
        tokio::spawn(async move {
            for _ in 0..CDR_BURST {
                buffer.write(&call, 2_000).await;
            }
        })
        .await
        .expect("the burst is queued");
    }

    /// A call on `w0` still being set up, its copy on `w1`: the front proxy's
    /// cookie names the pair. What the caller heard so far is read off.
    async fn ringing_call(&self) -> String {
        let invite = "INVITE sip:bob@example.com SIP/2.0\r\n\
             Via: SIP/2.0/UDP 10.0.0.9:5060;branch=z9hG4bK-spin\r\n\
             Record-Route: <sip:10.0.0.1:5060;v=3;w_pri=w0;w_bak=w1;e=0;kid=k1;sig=abc;lr>\r\n\
             Max-Forwards: 70\r\n\
             From: <sip:alice@example.com>;tag=alicetag\r\n\
             To: <sip:bob@example.com>\r\n\
             Call-ID: spin@10.0.0.9\r\n\
             CSeq: 1 INVITE\r\n\
             Contact: <sip:alice@10.0.0.9:5060>\r\n\
             Content-Length: 0\r\n\r\n";
        self.caller.send_to(invite.as_bytes(), W0_SIP).await.expect("the INVITE leaves");
        self.until("the call is live on w0", |p| p.w0.active_calls() == 1).await;
        let calls = (self.w0.live_calls_probe())().expect("the live calls read");
        let call_ref = calls.first().expect("the call").call_ref.clone();
        let deadline = tokio::time::Instant::now() + EVENT_WITHIN;
        loop {
            let held = self.w1_store.get_call(PartitionRole::Backup, "w0", &call_ref).await;
            if matches!(held, Ok(Some(_))) {
                break;
            }
            assert!(tokio::time::Instant::now() < deadline, "the backup never held the call");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        while self.caller.try_recv().is_some() {}
        call_ref
    }

    /// Post an internal event of `topic` to `call_ref` on `w0`.
    fn post(&self, call_ref: &str, topic: &str) {
        self.w0.post_event(CallEvent::InternalEvent {
            call_ref: call_ref.to_string(),
            topic: topic.into(),
            outcome: String::new(),
            payload: serde_json::Value::Null,
            body: Vec::new(),
            incarnation: None,
        });
    }

    async fn until(&self, what: &str, done: impl Fn(&Pair) -> bool) {
        self.until_within(EVENT_WITHIN, what, done).await;
    }

    async fn until_within(&self, within: Duration, what: &str, done: impl Fn(&Pair) -> bool) {
        let deadline = tokio::time::Instant::now() + within;
        while !done(self) {
            assert!(tokio::time::Instant::now() < deadline, "never: {what}");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

fn identity(ordinal: &str) -> String {
    format!("{ordinal}-boot-1")
}

/// A call of another dialog, whose records make the CDR burst.
fn a_call() -> call::Call {
    let raw = "INVITE sip:carol@example.com SIP/2.0\r\n\
         Via: SIP/2.0/UDP 10.0.0.9:5060;branch=z9hG4bK-burst\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:alice@example.com>;tag=bursttag\r\n\
         To: <sip:carol@example.com>\r\n\
         Call-ID: burst@10.0.0.9\r\n\
         CSeq: 1 INVITE\r\n\
         Contact: <sip:alice@10.0.0.9:5060>\r\n\
         Content-Length: 0\r\n\r\n";
    let Ok(SipMessage::Request(invite)) = CustomParser::new().parse(raw.as_bytes()) else {
        panic!("the INVITE parses");
    };
    let config = B2buaConfig { self_ordinal: "w0".into(), ..Default::default() };
    build_initial_call(&invite, CALLER_AT, &config, &mut sip_ids::TurnIds::fixed(1), 1_000)
}

/// The membership and the clock the pair shares.
#[derive(Clone)]
struct Parts {
    membership: Arc<SimulatedMembership>,
    clock: Clock,
}

/// One worker's sockets: its SIP endpoint, its replication fabric and
/// listener, and the replication addresses of `w0` and `w1`.
struct Wiring {
    endpoint: Box<dyn UdpEndpoint>,
    network: Arc<dyn ReplicationNetwork>,
    listener: Box<dyn ReplicationListener>,
    repl: [SocketAddr; 2],
    /// The runtime its changelog server runs on, when not the core's.
    serve_on: Option<tokio::runtime::Handle>,
}

impl Parts {
    /// `w1` on a current-thread runtime and a thread of its own, on loopback
    /// sockets, `w0` replicating at `w0_repl`: its core, its store, its
    /// replication address and its runtime.
    fn backup_apart(
        self,
        network: Arc<dyn ReplicationNetwork>,
        w0_repl: SocketAddr,
    ) -> (Arc<B2buaCore>, Arc<ReplicatingCallStore>, SocketAddr, tokio::runtime::Handle) {
        let (up, is_up) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .name("backup".into())
            .spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("the backup's runtime builds");
                runtime.block_on(async move {
                    let sip = RealSignalingNetwork::new();
                    let endpoint =
                        sip.bind_udp(BindUdpOpts::new(LOOPBACK, 256)).await.expect("w1 binds");
                    let listener = network.listen(LOOPBACK).await.expect("w1 listens");
                    let w1_repl = listener.local_addr();
                    let repl = [w0_repl, w1_repl];
                    let wiring = Wiring { endpoint, network, listener, repl, serve_on: None };
                    let cdr = Arc::new(InMemoryCdrWriter::new());
                    let (core, store) = self.node("w1", wiring, cdr);
                    let core = Arc::new(core);
                    let own = tokio::runtime::Handle::current();
                    let _ = up.send((core.clone(), store, w1_repl, own));
                    pending::<()>().await
                })
            })
            .expect("the backup's thread starts");
        is_up.recv().expect("the backup is up")
    }

    fn node(
        &self,
        ordinal: &str,
        wiring: Wiring,
        cdr: Arc<dyn CdrWriter>,
    ) -> (B2buaCore, Arc<ReplicatingCallStore>) {
        let Wiring { endpoint, network, listener, repl, serve_on } = wiring;
        let sip_at = endpoint.local_addr();
        let store = Arc::new(ReplicatingCallStore::new(1, self.clock.clone()));
        let setup = ReplicationSetup {
            network,
            membership: self.membership.clone(),
            store: store.clone(),
            listener,
            serve_on,
            addr_resolver: Arc::new(FnPeerResolver(move |p: &Peer| match p.ordinal.as_str() {
                "w0" => repl[0],
                _ => repl[1],
            })),
            incarnation_gen: 1,
            puller: PullerConfig::fast_test(),
            serve: ServeConfig { noop_interval: NOOP_PERIOD, ..ServeConfig::default() },
            replica: b2bua::ReplicaConfig::default(),
            write_path: Default::default(),
            verdict: Default::default(),
            thaw: Default::default(),
            peer_sip: Default::default(),
        };
        let deps = B2buaDeps {
            identity: identity(ordinal),
            config: B2buaConfig {
                self_ordinal: ordinal.into(),
                sip_local_ip: sip_at.ip().to_string(),
                sip_local_port: sip_at.port(),
                // The test process's own load never refuses the call.
                overload_panic_elu_threshold: 1.1,
                ..Default::default()
            },
            decision: Arc::new(ScriptedDecisionEngine::route_all_to(
                CALLEE_AT.ip().to_string(),
                CALLEE_AT.port(),
            )),
            limiter: Arc::new(NoopLimiter),
            cdr,
            store_faults: Default::default(),
            wire_faults: Default::default(),
            turn_probe: Default::default(),
            clock: self.clock.clone(),
            id_gen: Arc::new(IdGen::seeded(0xB2B1)),
            refusals: None,
            deferred_ceilings: None,
            replication: Some(setup),
            metrics: B2buaMetrics::new(),
            adaptation_http: None,
            compose: Default::default(),
            capacity: None,
            generations: None,
            rewrite_notes: None,
            release_on: None,
        };
        let core = B2buaCore::spawn_with_services(endpoint, deps, vec![spin_service()]);
        (core.expect("one home"), store)
    }
}
