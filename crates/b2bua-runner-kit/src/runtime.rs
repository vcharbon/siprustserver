//! The main runtime a worker binary serves on ([`poll_watchdog::runtime`]),
//! beside the process's other [`threads`](crate::threads).

use std::future::Future;
use std::process::ExitCode;

/// Start the process's runtime threads, then run `serve` to its exit code
/// ([`poll_watchdog::runtime::block_on`]); a thread that does not start fails
/// the process, naming `binary`.
pub fn block_on(binary: &str, serve: impl Future<Output = ExitCode>) -> ExitCode {
    if let Err(e) = crate::threads::start() {
        eprintln!("{binary}: a runtime thread did not start: {e}");
        return ExitCode::FAILURE;
    }
    poll_watchdog::runtime::block_on(binary, serve)
}
