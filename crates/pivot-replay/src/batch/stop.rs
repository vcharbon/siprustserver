//! What ends the batch process from outside: SIGTERM, SIGINT or SIGHUP, and
//! the death of the process that started it, the harness that writes its lines.
//! Either hangs up every running cell and lets each write its line; the process
//! then ends, its end gates not read and no `end` line written. The harness's stdin
//! closing while it lives is no stop: the cells in flight run to their ends.

use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

use pivot_interpreter::HANG_UP_WITHIN;
use rustix::event::{poll, PollFd, PollFlags};
use rustix::process::{getppid, pidfd_open, PidfdFlags};
use tokio::signal::unix::{signal, Signal, SignalKind};

use super::{Host, Registered};

/// The exit code of a process a stop ended.
pub const SIGNALLED: i32 = 143;

/// How long a stopped batch waits for its cells' lines: their hang-up, then
/// their bundles written. Under the harness's kill grace
/// (`ts/lab-host/src/replay-batch.ts` `KILL_GRACE_MS`).
const LINES_WITHIN: Duration = HANG_UP_WITHIN.saturating_add(Duration::from_secs(2));

/// Says `line` on stderr; lost where the harness that read it died.
fn say(line: &str) {
    let _ = writeln!(std::io::stderr(), "replay batch: {line}");
}

/// SIGTERM, SIGINT and SIGHUP, as any comes.
struct Signals {
    term: Signal,
    int: Signal,
    hup: Signal,
}

impl Signals {
    fn listen() -> std::io::Result<Signals> {
        Ok(Signals {
            term: signal(SignalKind::terminate())?,
            int: signal(SignalKind::interrupt())?,
            hup: signal(SignalKind::hangup())?,
        })
    }

    async fn next(&mut self) {
        tokio::select! {
            _ = self.term.recv() => {}
            _ = self.int.recv() => {}
            _ = self.hup.recv() => {}
        }
    }
}

/// Stops `host`'s batch at the first signal or its harness's death, and ends
/// the process once its cells wrote their lines, [`LINES_WITHIN`] passed, or
/// a further signal came.
pub(super) async fn on_stop<P: Registered>(host: Arc<Host<P>>) {
    let mut signals = match Signals::listen() {
        Ok(signals) => signals,
        Err(why) => return say(&format!("signals not heard, a stop ends no call: {why}")),
    };
    let why = tokio::select! {
        () = signals.next() => "signalled",
        () = harness_died() => "the process that started the batch died",
    };
    host.running.stop();
    say(&format!("{why}; hanging up, then ending: {}", host.running));
    tokio::select! {
        _ = tokio::time::timeout(LINES_WITHIN, host.running.none_left()) => {}
        () = signals.next() => {}
    }
    std::process::exit(SIGNALLED);
}

/// Returns once the process that started this one died; never where the host
/// does not let it be watched. A thread of its own waits on the process, so
/// the runtime ends without it.
async fn harness_died() {
    let Some(harness) = getppid() else { return std::future::pending().await };
    let watched = pidfd_open(harness, PidfdFlags::empty());
    if getppid() != Some(harness) {
        return;
    }
    let (died, told) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let waited = watched.and_then(|process| {
            let mut exit = [PollFd::new(&process, PollFlags::IN)];
            rustix::io::retry_on_intr(|| poll(&mut exit, None))
        });
        let _ = died.send(waited.map(drop));
    });
    if let Ok(Err(why)) = told.await {
        say(&format!(
            "the process that started the batch is not watched, its death ends no call: {why}"
        ));
        std::future::pending::<()>().await;
    }
}

/// Ends the process at the first SIGTERM, SIGINT or SIGHUP, its cell's call
/// left as it stands: a process that runs one cell and serves no lines.
pub async fn on_signal() {
    let Ok(mut signals) = Signals::listen() else { return };
    signals.next().await;
    say("signalled; ending with its cells in flight");
    std::process::exit(SIGNALLED);
}
