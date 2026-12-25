//! The threads beside a worker's main runtime, each a current-thread runtime
//! of its own, so what blocks there holds that thread alone:
//!
//! - `control`: the probe server's `/ready`, `/readyz` and `/healthz`, which
//!   answer while every main runtime worker is held; `/metrics` is served on
//!   the same listener and rendered on the main runtime. Watched by the poll
//!   watchdog.
//! - `repl`: the changelog server (accept, serve, each peer's back-channel),
//!   so a stream keeps talking while a call turn holds a main runtime thread.
//!   Watched by the poll watchdog.
//! - `cdr`: the CDR drainer and its sink (file writes block by design, a
//!   broker session's tasks run there). The poll watchdog never watches it:
//!   a sink that stalls costs records, counted, never the process.
//!
//! - `securing`: the handshakes of the homes over TLS, started with the first such
//!   home, so a flood of them takes this thread's time and never a call's. Unwatched:
//!   each handshake is bounded in time, and as many as run at once.
//!
//! [`start`] runs once, before the worker serves ([`crate::runtime::block_on`]).
//! A process that never started them (a test on a runtime of its own) runs
//! each on the runtime of the calling task.

use std::io;
use std::sync::{mpsc, OnceLock};

use poll_watchdog::Watchdog;
use tokio::runtime::{Builder, Handle};

use crate::runtime::THREAD_STACK_BYTES;

/// The started threads' runtimes.
struct Threads {
    control: Handle,
    repl: Handle,
    cdr: Handle,
}

static THREADS: OnceLock<Threads> = OnceLock::new();

/// Start the threads, once per process. `Err` when one does not start: the
/// worker refuses to boot.
pub fn start() -> io::Result<()> {
    if THREADS.get().is_some() {
        return Ok(());
    }
    let threads = Threads {
        control: Watchdog::process().runtime_thread("control", THREAD_STACK_BYTES)?,
        repl: Watchdog::process().runtime_thread("repl", THREAD_STACK_BYTES)?,
        cdr: runtime_thread("cdr")?,
    };
    let _ = THREADS.set(threads);
    Ok(())
}

/// The securing thread's runtime, started on the first call and one for the process's
/// life. `Err` when it does not start: the worker refuses to boot.
pub(crate) fn securing() -> Result<Handle, String> {
    static SECURING: OnceLock<Result<Handle, String>> = OnceLock::new();
    let start = || runtime_thread("securing").map_err(|e| format!("the securing thread: {e}"));
    SECURING.get_or_init(start).clone()
}

/// The control thread's runtime, or the calling task's when [`start`] has
/// not run.
pub fn control() -> Handle {
    THREADS.get().map_or_else(Handle::current, |threads| threads.control.clone())
}

/// The replication thread's runtime, or the calling task's when [`start`]
/// has not run.
pub fn repl() -> Handle {
    THREADS.get().map_or_else(Handle::current, |threads| threads.repl.clone())
}

/// The CDR thread's runtime, or the calling task's when [`start`] has not
/// run.
pub fn cdr() -> Handle {
    THREADS.get().map_or_else(Handle::current, |threads| threads.cdr.clone())
}

/// A current-thread runtime with every driver enabled, on a thread named
/// `name` that serves it for the process's life, unwatched.
pub(crate) fn runtime_thread(name: &str) -> io::Result<Handle> {
    let (built, handle) = mpsc::channel();
    std::thread::Builder::new().name(name.into()).stack_size(THREAD_STACK_BYTES).spawn(
        move || match Builder::new_current_thread().enable_all().build() {
            Ok(runtime) => {
                let _ = built.send(Ok(runtime.handle().clone()));
                runtime.block_on(std::future::pending::<()>());
            }
            Err(e) => {
                let _ = built.send(Err(e));
            }
        },
    )?;
    handle.recv().map_err(|_| io::Error::other(format!("the {name} thread ended at its start")))?
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A task spawned on a started thread runs while the thread that spawned
    /// it is held: the runtimes share no thread.
    #[test]
    fn a_task_on_a_runtime_thread_runs_while_its_spawner_is_held() {
        let runtime = runtime_thread("test").expect("the thread starts");
        let (ran, done) = mpsc::channel();
        runtime.spawn(async move {
            let _ = ran.send(std::thread::current().name().map(str::to_owned));
        });
        let name = done.recv_timeout(std::time::Duration::from_millis(500));
        assert_eq!(name, Ok(Some("test".to_owned())));
    }
}
