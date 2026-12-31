//! Standalone, containerizable SIP front-proxy process.
//!
//! Wires the `sip-proxy` library over the **real, non-recording** UDP transport
//! (`sip_net::RealSignalingNetwork`) into the production data path:
//!   - `LoadBalancerStrategy` — HRW worker selection + HMAC-signed Record-Route
//!     stickiness cookie, signed and checked under the one `PROXY_HMAC_KEY`
//!     (no previous key: ADR-0046 §7).
//!   - The worker pool ([`sip_proxy_runner::discovery`]): the EndpointSlices of
//!     the worker Service (ADR-0012 D4), or a fixed `PROXY_WORKERS` list.
//!   - `HealthProbe` — OPTIONS to workers from the pool's first listing on,
//!     then every tick, feeding the `WorkerLoadObserver` band classifier
//!     (above-critical workers are excluded from new-dialog selection). Health
//!     writes flow through the registry's `control()` seam, so an unanswered
//!     worker is demoted `Dead` and routing reacts. Its first round latches
//!     the first worker view (ADR-0050 §11).
//!   - `EluCpsGate` self-gate: EWMA-smoothed intake pressure
//!     (packet age at dequeue, recorded by every recv shard) + a per-class CPS
//!     token bucket shed external new-dialog non-emergency INVITEs under
//!     self-overload (a stateless bare 503, the same for every copy). A 100 ms
//!     `tokio::time::interval` task drives its load sampler. `PROXY_SELF_GATE=0`
//!     reverts to the always-admit gate.
//!   - Prometheus `/metrics` + `/healthz` + `/readyz` + `/fitz` (`probe-http`),
//!     served from a watched current-thread runtime of their own, so the
//!     probes answer while the shards hold every runtime thread (`/metrics`
//!     is rendered on the shards' runtime), and `/debug/flamegraph` on a
//!     loopback listener of its own (`501`
//!     without the `flamegraph` feature).
//!
//! Config via env, read once before the first bind
//! ([`sip_proxy_runner::config`]). Unset takes the default; a value set
//! empty, malformed or out of its range refuses the boot, naming every
//! problem (ADR-0046). Only the `PROXY_UDP_*BUF` pair gives empty a meaning.
//!   PROXY_LISTEN     SIP listen ip:port — the INTERNAL face, an IP literal
//!                    (default 0.0.0.0:5060; dual-face: never a wildcard)
//!   PROXY_ADVERTISE  host:port stamped on Via/Record-Route for internal-face
//!                    egress (default: the listen address; REQUIRED when the
//!                    listen IP is unspecified)
//!   PROXY_LISTEN_EXT external-face listen ip:port, an IP literal — enables
//!                    DUAL-FACE mode: a second UDP socket on the caller plane; a
//!                    message crosses between the faces (ADR-0048)
//!   PROXY_ADVERTISE_EXT  external-face advertise (default: PROXY_LISTEN_EXT,
//!                    which is never a wildcard: each face binds its own IP)
//!   PROXY_WORKERS    fixed worker pool "id@ip:port,..." (default unset →
//!                    EndpointSlice discovery; ADR-0012 D4)
//!   PROXY_WORKER_SERVICE  headless worker Service to watch  (default b2bua-worker)
//!   PROXY_WORKER_PORT     SIP port of each pod IP, 1..65535 (default 5060)
//!   PROXY_NAMESPACE  namespace of the worker Service (default POD_NAMESPACE,
//!                    else the pod's own service-account namespace; required
//!                    for discovery when none is known)
//!   PROXY_METRICS    /metrics, /healthz, /readyz, /fitz listen ip:port, an IP
//!                    literal, IPv6 with or without brackets (default 0.0.0.0:9090)
//!   PROXY_DEBUG      /debug/flamegraph listen ip:port, loopback only
//!                    (default 127.0.0.1:9097; `501` without the `flamegraph`
//!                    feature)
//!   PROXY_QUEUE      inbound UDP queue depth, packets ≥ 1  (default 8192)
//!   SIP_EXEMPTIONS   comma-separated shapes accepted against the RFC, read at
//!                    ingress only (default none; a name no exemption has is
//!                    refused, as is a blank value)
//!   PROXY_UDP_SNDBUF SO_SNDBUF requested on every signalling socket, bytes ≥ 1
//!                    (default 4 MiB; empty = kernel wmem_default; the kernel
//!                    clamps at wmem_max). Size it well above the neighbour
//!                    unresolved queue (unres_qlen_bytes) — ADR-0033
//!   PROXY_UDP_RCVBUF SO_RCVBUF requested on every signalling socket, bytes ≥ 1
//!                    (default 4 MiB; empty = kernel rmem_default; the kernel
//!                    clamps at rmem_max). Overflow is counted in
//!                    sip_proxy_udp_kernel_rx_dropped_total
//!   PROXY_SHARD_STALL_MS  a recv shard still on one packet past this is
//!                    stalled: /healthz and /readyz 503, gauge
//!                    sip_proxy_recv_shards_stalled, ms ≥ 1 (default 2000);
//!                    a shard waiting on an empty socket is never stalled
//!   PROXY_RECV_SHARDS  N reuse-port recv sockets/cores, 1..1024 (default 1;
//!                    >1 shards the serial recv loop across N sockets; kernel
//!                    flow-hashing keeps each UAC src:port on one socket so
//!                    per-flow ordering holds)
//!   PROXY_INTAKE_SHED_PCT  queue depth, percent 0..100 of PROXY_QUEUE, at
//!                    which new non-emergency INVITEs are shed at intake
//!                    (default 50; floored at one queued packet)
//!   PROXY_BIND_RETRY_INTERVAL_MS  cadence of bind retries while a port is
//!                    still held (EADDRINUSE), ms ≥ 1   (default 200)
//!   PROXY_BIND_RETRY_DEADLINE_MS  bind-retry give-up deadline, ms ≥ 1; must
//!                    exceed PROXY_DRAIN_GRACE_MS (refused at boot) so a
//!                    recreated pod waits out its predecessor instead of
//!                    crash-looping (default 20000)
//!   PROXY_DRAIN_GRACE_MS  SIGTERM (/readyz Draining) to exit, ms ≥ 1 (8800),
//!                    past the withdrawal of the node's routes (ADR-0056)
//!   PROXY_STUCK_POLL_CPU_MS  the CPU one poll may spend on one runtime thread
//!                    before the proxy exits with the watchdog's code, its
//!                    routes then withdrawn (ADR-0057 §6), ms 100..=600000
//!                    (default 10000); only the poll's own CPU counts
//!   TOKIO_WORKER_THREADS  the runtime's threads, ≥ 2 (default the cores, 2 at least)
//!   PROXY_EXT_INTERFACE / PROXY_EXT_NEXT_HOPS / PROXY_EXT_FACE_CHECK_MS  the
//!                    external interface, its IPv4 next hops, read every 500 ms:
//!                    /readyz wants it up, one hop resolved (default: no check)
//!   PROXY_RANK_NODES  the proxy nodes in order, the preferred one first: this
//!                    proxy ranks its node's routes by the workers it sees
//!                    (ADR-0084; default none). It needs PROXY_NODE_NAME,
//!                    PROXY_RANK_ADVERTISEMENTS (BGPAdvertisement names, each
//!                    before its `-<node>`), PROXY_RANK_NAMESPACE and
//!                    PROXY_RANK_WORKERS (the deployment's workers)
//!   PROXY_RANK_HOLD_MS  the least time between the rank changes of two
//!                    neighbours in that list, ms (default 8000)
//!   PROXY_HMAC_KID   stickiness cookie key id              (default k0)
//!   PROXY_HMAC_KEY   stickiness cookie secret, ≥ 32 bytes  (REQUIRED, no
//!                    default; every proxy of a cluster shares it); a key
//!                    derived from it keys the To-tags of the proxy's own finals
//!   PROXY_CLUSTER_KEY  the workers' shared key, 32..64 bytes, signing dead
//!                    notices and probes (none)
//!   HEALTH_INTERVAL_MS / HEALTH_TIMEOUT_MS  OPTIONS probe tick and reply
//!                    window, ms ≥ 1                  (default 1000 / 1600)
//!   HEALTH_THRESHOLD  consecutive misses that mark a worker Dead, ≥ 1
//!                    (default 2)
//!   HEALTH_ISOLATION_MS  no worker answer for this long: /fitz unfit
//!                    `isolated`, ms ≥ HEALTH_INTERVAL_MS + 500 (default 2000)
//!   The band, hysteresis, AIMD and cap defaults below (LB_*) are calibration
//!   starting points, not measured values (ADR-0009 X6): retune them against
//!   an overload sweep.
//!   LB_ELU_SOFT / LB_ELU_HARD / LB_ELU_CRITICAL  worker ELU bands, each in
//!                    (0, 1], soft < hard < critical (default 0.4 / 0.5 / 0.65)
//!   LB_BAND_HYSTERESIS  in [0, 1), below the narrower band gap (default 0.05)
//!   LB_AIMD_DECREASE_FACTOR  in (0, 1)                     (default 0.5)
//!   LB_AIMD_INCREASE_STEP_CPS  > 0                         (default 2)
//!   LB_AIMD_COOLDOWN_TICKS  > 0, the 1000 ms ticks a decrease blocks
//!                    increases for; × 1000 ms ≥ one probe cycle (default 5)
//!   LB_CAP_INITIAL_CPS / LB_CAP_CEILING_CPS / LB_CAP_FLOOR_CPS  > 0,
//!                    floor ≤ initial ≤ ceiling       (default 30 / 200 / 1)
//!   PROXY_RESOLVER_PREWARM  comma-separated host:port DNS targets to resolve
//!                    at startup and pin permanently warm      (default none)
//!   PROXY_RESOLVER_POSITIVE_TTL_MS  resolver positive-cache TTL, ms ≥ 1
//!                    (default 60000)
//!   PROXY_RESOLVER_NEGATIVE_TTL_MS  resolver negative-cache TTL, ms ≥ 1
//!                    (default 5000)
//!   PROXY_RESOLVER_LOOKUP_TIMEOUT_MS  bound on one name lookup, ms ≥ 1
//!                    (default 2000)
//!   PROXY_SELF_GATE  1|true|yes|on → ELU/CPS self-gate, 0|false|no|off →
//!                    always-admit                          (default on)
//!   PROXY_SELF_GATE_ELU_CRITICAL  ELU shed threshold, (0, 1] (default 0.80)
//!   PROXY_SELF_GATE_CPS_SIZE      CPS bucket capacity, ≥ 1 (default 50)
//!   PROXY_SELF_GATE_CPS_RATE      CPS bucket refill /s, ≥ 1 (default 100):
//!                    above the deployment's whole new-call rate: when one
//!                    proxy of an active pair is lost, the other admits all
//!                    of it
//!   PROXY_BRANCH_MEMO_MAX_BYTES / _MAX_ENTRIES  accounted bytes and entries of
//!                    the CANCEL/ACK/retransmission memo, ≥ 1 (default 192 MiB
//!                    and the 78 643 heaviest entries it holds); at
//!                    PROXY_BRANCH_MEMO_MEAN_RING_MS (default 30000), the
//!                    INVITE entry cap and PROXY_BRANCH_MEMO_INVITES_PER_CALL
//!                    (2 to 100, default 2) they hold PROXY_SELF_GATE_CPS_RATE's
//!                    calls (refused at boot)
//!   PROXY_INVITE_TXN_TIMEOUT_SEC  the workers' INVITE bound, 33..=600 (default
//!                    158): an INVITE memo entry lives it + Timer H at most

// ADR-0051 §3
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::string_slice,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::unwrap_used
    )
)]

#[cfg(not(target_env = "msvc"))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::process::ExitCode;

use sip_proxy_runner::config::ProxyConfig;
use sip_proxy_runner::outside::OutsideFaces;

fn main() -> ExitCode {
    sip_proxy_runner::runtime::block_on("sip-proxy-runner", serve())
}

/// The proxy from boot to exit. A refused boot is logged once while the log
/// writer runs; a refused boot or a data-path task that ended exits
/// non-zero, after the writer has drained.
async fn serve() -> ExitCode {
    let observe_guard = match observe::init_production("sip-proxy-runner") {
        Ok(guard) => guard,
        Err(e) => {
            eprintln!("sip-proxy-runner FATAL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let exit_code = match run().await {
        Ok(code) => code,
        Err(refusal) => {
            tracing::error!(error = %refusal, "refusing to start");
            1
        }
    };
    drop(observe_guard);
    if exit_code != 0 {
        std::process::exit(exit_code);
    }
    ExitCode::SUCCESS
}

async fn run() -> Result<i32, String> {
    #[cfg(not(target_env = "msvc"))]
    jemalloc_stats::log_config();
    sip_proxy_runner::serve::run(ProxyConfig::from_env()?, OutsideFaces::none()).await
}
