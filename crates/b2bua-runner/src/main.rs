//! Standalone, containerizable B2BUA worker process.
//!
//! Wires the `b2bua` library over the **real, non-recording** UDP transport
//! (`sip_net::RealSignalingNetwork` — no `Recorder` decorator, no simulated
//! fabric) and a **system wall clock** (`Clock::system`, so transaction/dialog
//! timers fire). The generic runner plumbing — env grammar, bind + ingress
//! brake, the worker's addresses and mode, deps defaults, probe server, gauge sampler,
//! SIGTERM/drain — lives in `b2bua-runner-kit` (shared with downstream runner
//! binaries per ADR-0016); this binary keeps only its OWN composition choices:
//!   - route: `ScriptedDecisionEngine::route_all_to_with_limiter(DEST, stress)`
//!     (this reference worker ships no call-control adapter; routing all
//!     calls to a fixed UAS mirrors the k8s `worker -> sipp-uas` topology).
//!     It attaches an always-on `B2BUA_STRESS_LIMITER` entry to every call
//!     (full-chain stress) and honors an inbound `X-Api-Call` `call_limiter`
//!     array so a dedicated stream can enforce a real cap. `B2BUA_DEST2`
//!     makes it `route_all_with_second`: a call goes there when the first
//!     destination fails, and no `X-Api-Call` is read.
//!   - CDR  : the JSON-lines file `B2BUA_CDR_FILE` names, else the RabbitMQ
//!     sink when `B2BUA_CDR_RABBITMQ_URL` is set, else the kit's discarding
//!     `NullCdrWriter` — any of them behind the bounded `BufferedCdrWriter`
//!     (drop-on-overload).
//!   - HA   : opt-in peer-to-peer replication with static or kube
//!     EndpointSlice membership.
//!   - alloc: jemalloc (+ heap-profiling `/debug/heap` route, jemalloc stats
//!     appended to `/metrics`).
//!
//! Config via env (optional unless marked; the generic `B2BUA_*`/`LIMITER_*`/`WORKER_*`
//! knobs are parsed by `b2bua_runner_kit::RunnerEnv` — see its field docs):
//!   B2BUA_LISTEN    SIP/signaling listen addr        (default 0.0.0.0:5060)
//!   B2BUA_ADVERTISE REQUIRED: the worker's IP-literal ip:port on every Via and
//!                   b-leg Call-ID, and standalone on every Contact. In k8s
//!                   inject the pod IP via downward API `status.podIP`.
//!   B2BUA_MODE      REQUIRED: `proxied` (behind the front proxy) or `standalone`
//!   B2BUA_OUTBOUND_PROXY  proxied only, REQUIRED there: the proxy's worker-facing
//!                   IP-literal ip:port every b-leg (worker→callee) request is
//!                   forced through (a preloaded plain `;lr` Route).
//!   B2BUA_CONTACT_ADDRESS proxied only, REQUIRED there: the proxy's peer-facing
//!                   IP-literal ip:port every Contact names.
//!                   (the full consistency table: `b2bua_runner_kit::addresses_from_lookup`)
//!   B2BUA_DEST      downstream UAS host:port          (default 127.0.0.1:5070)
//!   B2BUA_DEST2     a second UAS host:port, tried when B2BUA_DEST times out or refuses
//!                   with a status of B2BUA_FAILOVER_ON (default none)
//!   B2BUA_FAILOVER_ON those statuses, comma-separated (default 408,480,500,502,503,504)
//!   B2BUA_NO_ANSWER_MS how long B2BUA_DEST may ring before B2BUA_DEST2 is tried
//!                   (default 20000)
//!   B2BUA_METRICS   /metrics, /ready, /healthz listen addr (default 0.0.0.0:9091)
//!   B2BUA_ADMIN     operator and debug routes' listen addr, loopback only
//!                   (default 127.0.0.1:9094)
//!   B2BUA_QUEUE     inbound UDP queue depth (packets)  (default 8192)
//!   B2BUA_CAPTURE   pcapng file each SIP datagram sent and received is appended to,
//!                   a section per start (default none: no capture); refused with
//!                   an unspecified B2BUA_LISTEN, whose address no datagram states
//!   B2BUA_UDP_SNDBUF SO_SNDBUF on the signalling socket, bytes (default 4 MiB;
//!                   empty = kernel wmem_default; clamped at wmem_max) — ADR-0033
//!   B2BUA_UDP_RCVBUF SO_RCVBUF on the signalling socket, bytes (default 4 MiB;
//!                   empty = kernel rmem_default; clamped at rmem_max)
//!   B2BUA_ORDINAL   worker ordinal stamped in callRef  (default w0)
//!   POD_UID         worker identity, the pod UID (downward API); required with
//!                   discovered peers; unset in a static pool: a per-boot token
//!   B2BUA_CLUSTER_KEY the key the cluster's workers share to sign the via-extension,
//!                   and the proxies their probes (32..64 bytes; required with
//!                   B2BUA_REPL on; unset: none stated, none trusted, every
//!                   out-of-dialog OPTIONS taken ahead as a probe, a warning
//!                   at start) — ADR-0055 §12, ADR-0050 §12
//!   B2BUA_CDR_QUEUE buffered-CDR submit queue depth    (default 1024, at most 1048576; 0 = unbuffered, refused beside a RabbitMQ URL or a CDR file)
//!   B2BUA_CDR_RABBITMQ_URL / _QUEUE / _DECLARE / _MAX_LEN / _WINDOW / _*_TIMEOUT_MS / _BACKOFF*_MS
//!                   the RabbitMQ CDR sink (see `b2bua_runner_kit::RabbitMqCdrSettings`)
//!   B2BUA_CDR_FILE  the file each call's record is appended to, a JSON line each
//!                   (default none; refused beside B2BUA_CDR_RABBITMQ_URL)
//!   B2BUA_CONCURRENCY handler concurrency ceiling       (default 8192; safety, not a rate cap)
//!   B2BUA_CALL_CAP  live per-call queues; a new INVITE at the cap less the headroom gets a 503 (default 1_000_000)
//!   B2BUA_NEW_CALL_PERMIT_SHARE_PCT share of B2BUA_CONCURRENCY normal initial-INVITE turns may hold (default 50; 1..=100; emergency INVITEs draw the whole pool)
//!   B2BUA_NEW_CALL_QUEUE_HEADROOM_PCT share of B2BUA_CALL_CAP kept back from normal new INVITEs (default 5; 0..=99; emergency INVITEs and in-dialog requests reach the full cap)
//!   B2BUA_KEEPALIVE_SEC in-dialog OPTIONS keepalive interval (default 300 = 5 min, min 120)
//!   B2BUA_CAP_* per-call caps (ADR-0057): LEGS / ATTEMPTS / CDR_EVENTS (+ _PER_HOUR), TIMERS, REQUESTS, DIALOGS, HEADER_UPDATES, EXT_BYTES, ACTIONS_PER_TURN, SERVICE_HTTP_TIMEOUT_MS (defaults and relations in docs/TUNING.md; never 0)
//!   B2BUA_STUCK_POLL_CPU_MS the CPU one poll may spend on one runtime thread before the worker discharges the call it serves and exits with code 70 (default 10000; 100..=600000; ADR-0057 §6)
//!   B2BUA_REBOOT_BUDGET_SEC replicated-backup TTL / reboot budget (default 600; min 60, >= keepalive + Timer F + 10 s, > B2BUA_INVITE_TXN_TIMEOUT_SEC)
//!   B2BUA_SETUP_TIMEOUT_MS a-leg total setup deadline in ms, reroutes included (default 150000, strictly below B2BUA_INVITE_TXN_TIMEOUT_SEC; <= 0 disables)
//!   B2BUA_INVITE_TXN_TIMEOUT_SEC out-of-dialog INVITE txn bound, both call halves (default 158; range 33..=600)
//!   B2BUA_INVITE_FIRST_RESPONSE_TIMEOUT_SEC the worker gives up on a b-leg hop when NOTHING answers its initial INVITE, not even a 100 (default 5; range 2..=32; ADR-0044: the transaction keeps Timer A/B; in-dialog INVITE and non-INVITE never read it)
//!   B2BUA_CALL_CONTROL_TIMEOUT_MS setup budget from an INVITE's receipt to its final, whose rest a later failure consult gets, at least 200 ms (default 5000; positive — ADR-0022 X1)
//!   WORKER_ALLOWED_TARGET_SUFFIXES b-leg destination allow-list, comma-separated (default .svc.cluster.local; `*` = allow all, rollback sentinel; non-IP non-matching hosts are 503'd pre-leg)
//!   B2BUA_PRIVACY_SERVICE on (default) = this worker is the RFC 3323 privacy service and withholds the asserted identity a concealing Privacy names; off = the next hop is the trust boundary and the identity rides
//!   B2BUA_RELAY_HEADERS opt-in transparent header relay, comma-separated names copied from the a-leg INVITE onto every originated b-leg INVITE (default empty = no relay; structural headers never relayable)
//!   B2BUA_CDR_MESSAGE_RING per-leg message-ring cap on the call record: a leg keeps its opening (the initial INVITE up to its first final, the 2xx ACK) and the last N distinct SIP messages after it (default 0 = off)
//!   B2BUA_CDR_CAPTURED_HEADERS header names whose values every ring entry captures, comma-separated (default empty)
//!   B2BUA_CDR_FINAL_RESPONSE_HEADERS header names an INVITE final response's entry captures instead, comma-separated (default the captured ones)
//!   B2BUA_CDR_HEADER_VALUE_BYTES / _ENTRY_BYTES the most bytes a ring entry keeps of one captured value (default 512) and of all its header lines (default 2048); what is cut is marked truncated
//!   B2BUA_EVENT_QUEUE_REFUSE_DEPTH / _ACCEPT_DEPTH / _REFUSE_DELAY_MS / _REFUSE_INTERVAL_MS /
//!   _ACCEPT_DELAY_MS / _ACCEPT_HOLD_MS
//!                   a backed-up transaction event queue (by depth, or by its oldest event's
//!                   age held past the refusal delay for the interval) refuses new calls on the
//!                   OPTIONS answer (cause=overload) and at the admission ladder, and accepts
//!                   again after the hold (default 512 / 64 / 300 / 150 / 50 / 3000; roles,
//!                   relations, boot checks: `runner_env::event_queue_env`, ADR-0050 §9)
//!
//! Every relation between these is checked once, on the final configuration,
//! before anything is served (`b2bua_runner_kit::ConfigCheck`): an invalid set
//! refuses the start with one message naming every variable involved.
//!
//! ## Call limiter
//!   LIMITER_URL             the shared limiter, [http://]host:port; unset → NoopLimiter (fail-open)
//!   LIMITER_REFRESH_SECONDS lease refresh cadence, below the service lease    (default 40)
//!   LIMITER_TIMEOUT_MS      per-request fail-open budget                     (default 150)
//!   B2BUA_STRESS_LIMITER_ID always-on limiter id on every call; "" disables  (default global-stress)
//!   B2BUA_STRESS_LIMITER_LIMIT cap for that entry (never rejects in practice) (default 999999)
//!
//! ## HA replication — opt-in via `B2BUA_REPL=1` (default off: unwired node)
//!   B2BUA_REPL / _REPL_LISTEN / _REPL_PORT / B2BUA_PEERS / B2BUA_REPL_SERVICE /
//!   B2BUA_NAMESPACE / B2BUA_REPL_*_MS / B2BUA_DEAD_*_MS  the replication
//!   grammar, its link and write-path bounds, the held ACK's bound and the
//!   dead-verdict bounds (see `b2bua_runner_kit::ReplicationSettings`,
//!   ADR-0045, ADR-0055 §3, ADR-0050 §3). The failover timings, each refused
//!   at boot off its range, the message naming both variables:
//!   B2BUA_REPL_NOOP_INTERVAL_MS  heartbeat of every served stream    (500)
//!   B2BUA_REPL_IDLE_TIMEOUT_MS   a silent stream reads down; a dead verdict
//!                                on a silent peer is confirmed this long
//!                                after its last frame; >= 2 x the Noop
//!                                interval                             (2000)
//!   B2BUA_REPL_OPEN_TIMEOUT_MS   an accepted connection with no opening
//!                                request is closed; >= the idle
//!                                timeout                              (4000)
//!   B2BUA_REPL_MAX_CONNECTIONS   inbound connections served at once;
//!                                one above is closed; >= 4            (64)
//!   B2BUA_REPL_ACK_BOUND_MS      the longest the ACK of a callee's non-2xx
//!                                waits for its turn; above the sync cap,
//!                                below T1                             (200)
//!   B2BUA_REPL_CANCEL_BOUND_MS   the longest a CANCEL's 200 and its
//!                                INVITE's 487 wait for their turn; above
//!                                the sync cap, below T1               (200)
//!   B2BUA_DEAD_VERDICT_HOLD_MS   the longest a verdict waits for the
//!                                replication link to confirm it, and what a
//!                                proxy told is kept; >= Timer F       (42000)
//!   B2BUA_DEAD_VERDICT_HELD_MAX  the most messages held per worker while
//!                                its death is confirmed                (1024)
//!
//! SIGTERM, or the worker's own endpoint withdrawn with no SIGTERM, latches
//! the worker into `Draining` (OPTIONS `200` with `X-Readiness: new=refuse;
//! cause=draining`, `/ready` `503`) so the proxy and k8s steer new calls away
//! while in-flight calls finish, then exits 0. A
//! transaction owner or router loop stalled past `B2BUA_LOOP_STALL_MS` fails
//! `/ready` and `/healthz`; one stalled past `B2BUA_LOOP_EXIT_MS`, or whose
//! task ended, exits the process non-zero.

// Use jemalloc instead of the glibc system allocator. Under the many tokio worker
// threads, glibc malloc spawns up to 8×ncpu arenas and retains freed chunks (it
// caps arena *count*, not per-arena high-water mark), so a churning SIP B2BUA's
// RSS ratchets monotonically up under sustained load and never returns memory to
// the OS — a no-chaos soak measured ~209 MiB/h growth with all logical state
// (active_calls/store/txn/repl) dead flat, leading to a node-cgroup OOM.
// jemalloc's decay-based purging returns dirty/muzzy pages to the OS (tuned
// aggressively via _RJEM_MALLOC_CONF on the worker container), bounding
// steady-state RSS. No logical leak exists; this is purely allocator retention.
// See deploy/helm/siprust/values-kind.yaml (worker env).
#[cfg(not(target_env = "msvc"))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::env;
use std::sync::Arc;

use b2bua::decision::test_adapter::SecondDestination;
use b2bua::decision::ScriptedDecisionEngine;
use b2bua_runner_kit::{env_or, split_host_port, validate_default_dest, ConfigCheck, RunnerEnv};
use call::LimiterEntry;

/// Always-on "stress" limiter entry attached to every routed call so the full
/// admit/release/refresh chain is exercised on all traffic (the endurance suite
/// drives this). `B2BUA_STRESS_LIMITER_ID` empty disables it; the default cap
/// (`B2BUA_STRESS_LIMITER_LIMIT`, default 999999) is high enough to never reject.
fn stress_limiter_from_env() -> Option<LimiterEntry> {
    let id = env_or("B2BUA_STRESS_LIMITER_ID", "global-stress");
    if id.trim().is_empty() {
        return None;
    }
    let limit = env::var("B2BUA_STRESS_LIMITER_LIMIT")
        .ok()
        .and_then(|s| s.trim().parse::<i64>().ok())
        .unwrap_or(999_999);
    Some(LimiterEntry { id, limit })
}

/// The second destination `B2BUA_DEST2` names and what a call goes to it on;
/// `None` when unset, an error for a value that is no number.
fn second_destination_from_env() -> Result<Option<SecondDestination>, String> {
    let Ok(dest) = env::var("B2BUA_DEST2") else { return Ok(None) };
    let (host, port) = split_host_port(&dest);
    let statuses = env_or("B2BUA_FAILOVER_ON", "408,480,500,502,503,504");
    let status = |s: &str| s.trim().parse().map_err(|e| format!("B2BUA_FAILOVER_ON {s:?}: {e}"));
    let failover_on = statuses.split(',').map(status).collect::<Result<_, _>>()?;
    let rings = env_or("B2BUA_NO_ANSWER_MS", "20000");
    let no_answer_ms = rings.parse().map_err(|e| format!("B2BUA_NO_ANSWER_MS {rings:?}: {e}"))?;
    Ok(Some(SecondDestination {
        host,
        port,
        failover_on,
        no_answer_ms: Some(no_answer_ms),
        second_no_answer_ms: None,
        features: None,
    }))
}

fn main() -> std::process::ExitCode {
    b2bua_runner_kit::runtime::block_on("b2bua-runner", serve())
}

/// The worker from boot to exit. The process subscriber comes first
/// (ADR-0026), so a refused boot is logged once, while its writer runs.
async fn serve() -> std::process::ExitCode {
    let _observe = match observe::init_production("b2bua-runner") {
        Ok(guard) => guard,
        Err(e) => {
            eprintln!("b2bua-runner FATAL: {e}");
            return std::process::ExitCode::FAILURE;
        }
    };
    match run().await {
        Ok(exit) => exit,
        Err(refusal) => {
            tracing::error!(error = %refusal, "refusing to start");
            std::process::ExitCode::FAILURE
        }
    }
}

/// Boot and serve until shutdown; `Err` is a refused boot.
async fn run() -> Result<std::process::ExitCode, String> {
    // Loud confirmation the jemalloc decay config (_RJEM_MALLOC_CONF) actually
    // parsed — a typo is silently ignored. Mirrored by the jemalloc_opt_*_decay_ms
    // gauges on /metrics.
    #[cfg(not(target_env = "msvc"))]
    jemalloc_stats::log_config();

    // The b-leg callee (`B2BUA_DEST`) is passed to the decision engine as an
    // unresolved host:port: the core never resolves a destination name for
    // sending. Behind the proxy (`B2BUA_MODE=proxied`) it resolves the
    // Request-URI name; without it the b-leg INVITE to a name fails at send.
    let dest = env_or("B2BUA_DEST", "127.0.0.1:5070");
    let (dest_host, dest_port) = split_host_port(&dest);
    let second = second_destination_from_env()?;
    let hosts: Vec<String> =
        second.iter().map(|s| s.host.clone()).chain([dest_host.clone()]).collect();
    let (host, stress) = (dest_host.clone(), stress_limiter_from_env());
    let engine = match second {
        Some(second) => {
            ScriptedDecisionEngine::route_all_with_second(host, dest_port, second, stress)
        }
        None => ScriptedDecisionEngine::route_all_to_with_limiter(host, dest_port, stress),
    };

    // Generic runner plumbing (b2bua-runner-kit): env grammar → bind (ingress
    // brake installed) → the worker's addresses → validated config + metrics/clock.
    let base = RunnerEnv::from_env()?.bind("b2bua-runner").await?;

    let cdr_sink = base.cdr_sink_from_env()?;

    let mut deps = base.deps(Arc::new(engine), cdr_sink).await;

    // Replication (opt-in): `None` leaves the node unwired.
    deps.replication = base.replication_setup_from_env().await?;

    // No extra ServiceDefs: the in-tree services (transfer, relay-first-18x)
    // ride `default_rules()` at runtime; `compose_services()` (lib.rs) is the
    // doc-generation registry.
    // This runner's own relation, checked with the generic ones on the final
    // configuration: the default callee is admissible under the worker's own
    // allow-list, or every call would be 503'd.
    let mut check = ConfigCheck::new();
    for host in &hosts {
        check.take(validate_default_dest(host, &deps.config.worker_allowed_target_suffixes));
    }
    let core = base.spawn(deps, Vec::new(), check)?;

    tracing::info!(
        pid = std::process::id(),
        listen = %base.local,
        %dest_host,
        dest_port,
        ordinal = %base.env.ordinal,
        queue = base.env.queue_max,
        cdr_queue = base.env.cdr_queue,
        "listening UDP; all calls route to the default callee (resolved per-call)"
    );

    // jemalloc footprint/purge/decay-config counters appended to `/metrics`,
    // and the `/debug/heap` jemalloc heap profile (needs the profiling build +
    // _RJEM_MALLOC_CONF=prof:true) so an RSS leak's sources are attributed,
    // not guessed. Same cfg as the #[global_allocator].
    #[cfg(not(target_env = "msvc"))]
    let extra_metrics: Option<probe_http::MetricsFn> =
        Some(Arc::new(jemalloc_stats::prometheus_text));
    #[cfg(target_env = "msvc")]
    let extra_metrics: Option<probe_http::MetricsFn> = None;
    #[cfg(not(target_env = "msvc"))]
    let heap: Option<probe_http::HeapDumpFn> = Some(Arc::new(jemalloc_stats::dump_profile));
    #[cfg(target_env = "msvc")]
    let heap: Option<probe_http::HeapDumpFn> = None;

    // Held in a binding for the process lifetime (accept loop aborts on drop).
    let _probe = base.spawn_probe_server(&core, extra_metrics, heap).await;

    base.spawn_gauge_sampler(&core);
    Ok(base.run_until_shutdown(&core).await)
}
