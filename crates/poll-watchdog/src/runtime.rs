//! The tokio runtime a SIP process serves on, with its thread stack size set
//! explicitly (ADR-0051 §4): a stack overflow aborts the process, so the
//! budget is stated, not inherited. Its threads register with the process's
//! poll watchdog on their first poll (ADR-0057 §6), which the process starts
//! once its configuration is read.

use std::future::Future;
use std::num::NonZero;
use std::process::ExitCode;
use std::time::Duration;

use tokio::runtime::{Builder, Runtime};

use crate::Watchdog;

/// The stack of every runtime thread, workers and blocking pool alike.
pub const THREAD_STACK_BYTES: usize = 4 * 1024 * 1024;

/// The most an exit waits for the runtime's threads.
pub const EXIT_THREADS_BOUND: Duration = Duration::from_secs(1);

/// The multi-thread runtime with every driver enabled, as `#[tokio::main]`
/// builds it, threads of [`THREAD_STACK_BYTES`], and the poll hooks of the
/// process's watchdog.
pub fn runtime() -> std::io::Result<Runtime> {
    let stated = std::env::var("TOKIO_WORKER_THREADS").ok();
    let cores = std::thread::available_parallelism().map_or(1, NonZero::get);
    let mut builder = Builder::new_multi_thread();
    builder.worker_threads(workers(stated.as_deref(), cores).map_err(std::io::Error::other)?);
    builder.enable_all().thread_stack_size(THREAD_STACK_BYTES);
    Watchdog::process().install(&mut builder);
    builder.build()
}

/// The workers of a process on `cores`, `TOKIO_WORKER_THREADS` being `stated`.
fn workers(stated: Option<&str>, cores: usize) -> Result<usize, String> {
    stated.map_or(Ok(cores), str::parse).map_err(|e| format!("TOKIO_WORKER_THREADS: {e}"))
}

/// Run `serve` to its exit code on [`runtime`]; a runtime that does not build
/// fails the process, naming `binary`.
pub fn block_on(binary: &str, serve: impl Future<Output = ExitCode>) -> ExitCode {
    block_on_within(binary, serve, EXIT_THREADS_BOUND)
}

fn block_on_within(
    binary: &str,
    serve: impl Future<Output = ExitCode>,
    _threads: Duration,
) -> ExitCode {
    match runtime() {
        Ok(runtime) => runtime.block_on(serve),
        Err(e) => {
            eprintln!("{binary}: the tokio runtime did not build: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod driven_tests;
#[cfg(test)]
mod tests;
