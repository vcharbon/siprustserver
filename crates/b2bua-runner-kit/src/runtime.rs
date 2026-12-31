//! The tokio runtime a worker binary runs on, with its thread stack size set
//! explicitly (ADR-0051 §4): a stack overflow aborts the process, so the
//! budget is stated, not inherited. Its threads register with the process's
//! poll watchdog on their first poll (ADR-0057 §6), which `RunnerEnv::bind`
//! starts.

use std::future::Future;
use std::num::NonZero;
use std::process::ExitCode;
use std::time::Duration;

use tokio::runtime::{Builder, Handle, Runtime};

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
pub(crate) fn runtime_of(workers: usize) -> std::io::Result<Runtime> {
    let mut builder = Builder::new_multi_thread();
    builder.worker_threads(workers);
    builder.enable_all().thread_stack_size(THREAD_STACK_BYTES).disable_lifo_slot();
    poll_watchdog::Watchdog::process().install(&mut builder);
    builder.build()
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

/// Start the process's runtime threads ([`crate::threads`]), run `serve` to
/// its exit code on [`runtime`], kept driven from the control thread, then return within
/// [`EXIT_THREADS_BOUND`] whatever its threads are doing; a runtime that does
/// not build fails the process, naming `binary`.
pub fn block_on(binary: &str, serve: impl Future<Output = ExitCode>) -> ExitCode {
    block_on_within(binary, serve, EXIT_THREADS_BOUND)
}

fn block_on_within(
    binary: &str,
    serve: impl Future<Output = ExitCode>,
    threads: Duration,
) -> ExitCode {
    if let Err(e) = crate::threads::start() {
        eprintln!("{binary}: a runtime thread did not start: {e}");
        return ExitCode::FAILURE;
    }
    match runtime() {
        Ok(runtime) => {
            let driven = crate::threads::control().spawn(keep_driven(runtime.handle().clone()));
            let code = runtime.block_on(serve);
            driven.abort();
            runtime.shutdown_timeout(threads);
            code
        }
        Err(e) => {
            eprintln!("{binary}: the tokio runtime did not build: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{mpsc, Arc};

    use super::*;

    #[test]
    fn a_process_has_a_worker_beside_the_one_a_turn_holds() {
        assert_eq!(workers(None, 1), Ok(2), "a process of one core");
        assert_eq!(workers(None, 16), Ok(16));
        assert_eq!(workers(Some("4"), 16), Ok(4));
        for refused in ["1", "0", "", "many"] {
            let error = workers(Some(refused), 16).expect_err("refused");
            assert!(error.contains("TOKIO_WORKER_THREADS"), "{error}");
        }
    }

    /// A task that holds its thread in one poll cannot hold the exit: the
    /// exit code comes back within the bound. Real threads and a real clock:
    /// the wedge is a thread that never returns to the runtime.
    #[test]
    fn a_thread_held_in_one_poll_does_not_hold_the_exit() {
        let release = Arc::new(AtomicBool::new(false));
        let held = release.clone();
        let (exited, exit) = mpsc::channel();
        let process = std::thread::spawn(move || {
            let serve = async move {
                let (started, start) = tokio::sync::oneshot::channel();
                tokio::spawn(async move {
                    let _ = started.send(());
                    while !held.load(Ordering::Relaxed) {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                });
                let _ = start.await;
                ExitCode::FAILURE
            };
            let code = block_on_within("test", serve, Duration::from_millis(20));
            let _ = exited.send(code);
        });
        let code = exit.recv_timeout(Duration::from_millis(500));
        release.store(true, Ordering::Relaxed);
        assert_eq!(code, Ok(ExitCode::FAILURE), "the exit came back with the thread still held");
        process.join().expect("the process thread ends");
    }
}

#[cfg(test)]
mod driven_tests;
