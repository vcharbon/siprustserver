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
use std::sync::OnceLock;

use poll_watchdog::{unwatched_thread, Watchdog};
use tokio::runtime::Handle;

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
        cdr: unwatched_thread("cdr", THREAD_STACK_BYTES)?,
    };
    let _ = THREADS.set(threads);
    Ok(())
}

/// The securing thread's runtime, started on the first call and one for the process's
/// life. `Err` when it does not start: the worker refuses to boot.
pub(crate) fn securing() -> Result<Handle, String> {
    static SECURING: OnceLock<Result<Handle, String>> = OnceLock::new();
    let start = || {
        unwatched_thread("securing", THREAD_STACK_BYTES)
            .map_err(|e| format!("the securing thread: {e}"))
    };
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
