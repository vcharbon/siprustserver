//! `call-limiter-runner` — the deployed limiter process.
//!
//! Binds the [`LimiterServer`] on the real (hyper) transport, exposing
//! `/v1/{admit,release,refresh,health}` + `/metrics` + `/healthz` on one port, and
//! runs a periodic janitor so even a fully idle server drops the sets whose
//! lease lapsed (the sweep-on-access path only fires on traffic).
//!
//! Stateless, no persistence: on restart the store is empty; the counted calls
//! re-register their sets on their next refresh (ADR-0040). The b2bua fails
//! open during the downtime. Deployed as a single replica (ClusterIP).
//!
//! SIGTERM or SIGINT stops serving at once: the listener and every open
//! connection close before exit, so a terminating pod never answers beside its
//! replacement (one authoritative store at a time). Its state is not worth a drain.
//!
//! Configured from the env: [`env`](mod@env) states the grammar.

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

mod env;

use std::future::Future;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use call_limiter::{CallStore, LimiterConfig, LimiterMetrics, LimiterServer};
use call_limiter_runner::{janitor, metrics_body};
use http_net::{HttpTransport, RealHttpNetwork};
use sip_clock::Clock;

/// The stack of every runtime thread (ADR-0051 §4).
const THREAD_STACK_BYTES: usize = 4 * 1024 * 1024;

fn main() -> ExitCode {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(THREAD_STACK_BYTES)
        .build();
    match runtime {
        Ok(runtime) => runtime.block_on(serve()),
        Err(e) => {
            eprintln!("call-limiter-runner FATAL: the tokio runtime did not build: {e}");
            ExitCode::FAILURE
        }
    }
}

/// The limiter from boot to exit. A refused boot is logged once while the log
/// writer runs, and exits 1 after the writer has drained.
async fn serve() -> ExitCode {
    let observe_guard = match observe::init_production("call-limiter-runner") {
        Ok(guard) => guard,
        Err(e) => {
            eprintln!("call-limiter-runner FATAL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let code = match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(refusal) => {
            tracing::error!(error = %refusal, "refusing to start");
            ExitCode::FAILURE
        }
    };
    drop(observe_guard);
    code
}

/// Boot and serve until a signal; an `Err` is the refusal of a boot that
/// cannot serve. The SIGTERM handler is installed before anything else: as
/// PID 1 a signal with no handler is lost.
async fn run() -> Result<(), String> {
    let sigterm = sigterm()?;
    #[cfg(not(target_env = "msvc"))]
    jemalloc_stats::log_config();
    let env = env::from_lookup(|key| std::env::var(key).ok())?;
    let cfg = LimiterConfig { lease_sec: env.lease_sec };

    #[expect(
        clippy::disallowed_methods,
        reason = "the limiter process's one clock, anchored on the system's at its start"
    )]
    let clock = Clock::checked_system().map_err(|e| e.to_string())?;
    let store = Arc::new(CallStore::new(cfg, clock));
    let server = LimiterServer::new(store.clone(), LimiterMetrics::new())
        .with_appended_metrics(metrics_body::appended);

    let addr = env.listen;
    let handle = RealHttpNetwork::new()
        .serve(addr, Arc::new(server))
        .await
        .map_err(|e| format!("failed to bind {addr}: {e}"))?;
    tracing::info!(
        %addr,
        lease_sec = cfg.lease_sec,
        janitor_sec = env.janitor_sec,
        "call-limiter listening"
    );

    janitor::spawn(Duration::from_secs(env.janitor_sec), move || store.sweep_now());

    let signal = tokio::select! {
        _ = tokio::signal::ctrl_c() => "SIGINT",
        _ = sigterm => "SIGTERM",
    };
    drop(handle);
    tracing::info!(signal, "stopped serving; exiting");
    Ok(())
}

/// The SIGTERM of a pod termination. A handler that cannot be installed
/// refuses the boot: as PID 1 the signal would be ignored and the pod would
/// serve on.
#[cfg(unix)]
fn sigterm() -> Result<impl Future<Output = ()>, String> {
    use tokio::signal::unix::{signal, SignalKind};
    let mut term = signal(SignalKind::terminate())
        .map_err(|e| format!("cannot install the SIGTERM handler: {e}"))?;
    Ok(async move {
        term.recv().await;
    })
}

/// Never resolves: only Ctrl-C drives shutdown off unix.
#[cfg(not(unix))]
fn sigterm() -> Result<impl Future<Output = ()>, String> {
    Ok(std::future::pending::<()>())
}
