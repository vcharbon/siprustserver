//! The tokio runtime a SIP process serves on, with its thread stack size set
//! explicitly (ADR-0051 §4): a stack overflow aborts the process, so the
//! budget is stated, not inherited. Its threads register with the process's
//! poll watchdog on their first poll (ADR-0057 §6), which the process starts
//! once its configuration is read.

use std::future::Future;
use std::num::NonZero;
use std::process::ExitCode;
use std::sync::OnceLock;
use std::time::Duration;

use tokio::runtime::{Builder, Handle, Runtime};

use crate::{unwatched_thread, Watchdog};

/// The stack of every runtime thread, workers and blocking pool alike.
pub const THREAD_STACK_BYTES: usize = 4 * 1024 * 1024;

/// The most an exit waits for the runtime's threads. A thread held in one poll
/// never returns to the scheduler, and dropping the runtime would wait for it
/// for ever, so a wedged loop would hold the exit it asked for.
pub const EXIT_THREADS_BOUND: Duration = Duration::from_secs(1);

/// The workers a runtime has at least. One call's turn may hold a worker: the
/// loops the calls share go on on another (`shared-loop`).
pub const MIN_WORKERS: usize = 2;

/// The multi-thread runtime with every driver enabled, as `#[tokio::main]`
/// builds it, threads of [`THREAD_STACK_BYTES`], and the poll hooks of the
/// process's watchdog. Its workers keep no LIFO slot: a task a stuck poll
/// woke last would wait there for ever, since no other worker steals from
/// it, and the stuck call's discharge needs every task but the stuck one. It
/// has a worker per core, or as many as `TOKIO_WORKER_THREADS` states, and
/// never fewer than [`MIN_WORKERS`].
pub fn runtime() -> std::io::Result<Runtime> {
    let stated = std::env::var("TOKIO_WORKER_THREADS").ok();
    let cores = std::thread::available_parallelism().map_or(MIN_WORKERS, NonZero::get);
    runtime_of(workers(stated.as_deref(), cores).map_err(std::io::Error::other)?)
}

/// The workers of a process on `cores`, `TOKIO_WORKER_THREADS` being `stated`.
fn workers(stated: Option<&str>, cores: usize) -> Result<usize, String> {
    let Some(stated) = stated else { return Ok(cores.max(MIN_WORKERS)) };
    match stated.trim().parse() {
        Ok(workers) if workers >= MIN_WORKERS => Ok(workers),
        _ => Err(format!(
            "TOKIO_WORKER_THREADS={stated} is no count of {MIN_WORKERS} or more: one call's turn \
             may hold a worker, and the loops every call needs go on on another"
        )),
    }
}

/// [`runtime`] with this many workers.
pub fn runtime_of(workers: usize) -> std::io::Result<Runtime> {
    let mut builder = Builder::new_multi_thread();
    builder.worker_threads(workers);
    builder.enable_all().thread_stack_size(THREAD_STACK_BYTES).disable_lifo_slot();
    Watchdog::process().install(&mut builder);
    builder.build()
}

/// The process's control thread, watched ([`Watchdog::runtime_thread`]) and
/// started on the first call: what must go on while every worker of
/// [`runtime`] is held runs there, the probes' answers among it.
pub fn control() -> Result<Handle, String> {
    static CONTROL: OnceLock<Result<Handle, String>> = OnceLock::new();
    let start = || {
        let started = Watchdog::process().runtime_thread("control");
        started.map_err(|e| format!("the control thread did not start: {e}"))
    };
    CONTROL.get_or_init(start).clone()
}

/// The thread the handshakes of the connections over TLS run on, started on the
/// first call and one for the process's life, so a flood of them takes its
/// time and never a call's. Unwatched: each handshake is bounded in time, and
/// so are those that run at once.
pub fn securing() -> Result<Handle, String> {
    static SECURING: OnceLock<Result<Handle, String>> = OnceLock::new();
    let start = || unwatched_thread("securing").map_err(|e| format!("the securing thread: {e}"));
    SECURING.get_or_init(start).clone()
}

/// How often [`keep_driven`] wakes the runtime: the longest its sockets and
/// timers go undriven.
const DRIVEN_WITHIN: Duration = Duration::from_millis(10);

/// Keep a free thread of `runtime` on its sockets and timers. The thread that
/// drives them runs the task they wake, and tokio wakes no other thread for
/// one task alone: held by it, the runtime hears nothing while its other
/// threads sleep. A task from outside wakes one of those, which drives once
/// it finds no more to run.
async fn keep_driven(runtime: Handle) {
    loop {
        tokio::time::sleep(DRIVEN_WITHIN).await;
        runtime.spawn(std::future::ready(()));
    }
}

/// Run `serve` to its exit code on [`runtime`], kept driven from the
/// [`control`] thread, then return within [`EXIT_THREADS_BOUND`] whatever its
/// threads are doing; a runtime that does not build fails the process, naming
/// `binary`.
pub fn block_on(binary: &str, serve: impl Future<Output = ExitCode>) -> ExitCode {
    block_on_within(binary, serve, EXIT_THREADS_BOUND)
}

fn block_on_within(
    binary: &str,
    serve: impl Future<Output = ExitCode>,
    threads: Duration,
) -> ExitCode {
    let built = runtime().map_err(|e| format!("the tokio runtime did not build: {e}"));
    match built.and_then(|runtime| Ok((runtime, control()?))) {
        Ok((runtime, control)) => {
            let driven = control.spawn(keep_driven(runtime.handle().clone()));
            let code = runtime.block_on(serve);
            driven.abort();
            runtime.shutdown_timeout(threads);
            code
        }
        Err(e) => {
            eprintln!("{binary}: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod driven_tests;
#[cfg(test)]
mod tests;
