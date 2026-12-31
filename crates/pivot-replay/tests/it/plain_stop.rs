//! What ends a `pivot-replay batch` process from outside: a SIGTERM or a
//! SIGHUP, and the death of the process that writes its lines. Either hangs up
//! every running cell, writes their `cell` lines and ends the process with no
//! `end` line; a second SIGTERM ends it at once.

use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use rustix::process::{kill_process, Pid, Signal};

use crate::batch_lines::{cell_of, held_case, Batch};
use crate::plain_batch::{scratch, stand_b2bua};

/// How long a stopped process may take to write its cells' lines and end.
const ENDED_WITHIN: Duration = Duration::from_secs(5);

/// Sends `signal` to the process `pid`.
fn send(pid: u32, signal: Signal) {
    let pid = Pid::from_raw(pid as i32).expect("a process id");
    kill_process(pid, signal).expect("the signal sent");
}

/// The batch-spec of a lane whose system's gauges nobody reads, under `dir`.
fn batch_spec(dir: &Path) -> PathBuf {
    Batch::spec(dir, serde_json::json!({ "lane": "hosted" }))
}

/// `stop` told of a batch, its process started by `command` from the binary's
/// path and the batch-spec's, while its one call talks: the cell's line comes,
/// stopped, then the batch's lines end, no `end` line among them, and the
/// system holds no call.
fn stopped_while_talking(
    run: &str,
    command: impl FnOnce(&str, &Path) -> Command,
    stop: impl FnOnce(&mut Batch) + Send + 'static,
) {
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("a runtime");
    let (h, b2bua) = stand_b2bua(&rt);
    let dir = scratch(run);
    let case = held_case(&dir, "s9", "s10");
    let (spec, _) = cell_of(&dir, &case, "talking", b2bua.addr);
    let mut command = command(env!("CARGO_BIN_EXE_pivot-replay"), &batch_spec(&dir));
    rt.block_on(async {
        tokio::task::spawn_blocking(move || {
            let mut batch = Batch::over(&mut command);
            batch.say(&spec);
            let inject = batch.line();
            assert!(inject["inject"].is_object(), "the call talks: {inject}");
            stop(&mut batch);
            let line = batch.line_within(ENDED_WITHIN).expect("the running cell's line");
            assert_eq!(line["cell"]["spec"], spec.as_str(), "{line}");
            assert_eq!(line["cell"]["exit"], 5, "{line}");
            assert_eq!(batch.line_within(ENDED_WITHIN), None, "the batch's lines end there");
        })
        .await
        .expect("the batch ran")
    });
    rt.block_on(b2bua_harness::settle_until(|| b2bua.is_reaped()));
    b2bua.assert_fully_reaped();
    drop(h);
}

#[test]
fn a_sigterm_hangs_up_every_cell_before_the_process_ends() {
    stopped_while_talking(
        "stop-sigterm",
        |binary, spec| {
            let mut command = Command::new(binary);
            command.arg("batch").arg(spec);
            command
        },
        |batch| send(batch.pid(), Signal::TERM),
    );
}

/// The terminal the batch runs under closed.
#[test]
fn a_sighup_hangs_up_every_cell_before_the_process_ends() {
    stopped_while_talking(
        "stop-sighup",
        |binary, spec| {
            let mut command = Command::new(binary);
            command.arg("batch").arg(spec);
            command
        },
        |batch| send(batch.pid(), Signal::HUP),
    );
}

/// The batch's parent dies while the test still holds its stdin open: what
/// ends the call is the death, not the end of the input.
#[test]
fn the_death_of_the_process_that_started_the_batch_hangs_up_every_cell() {
    stopped_while_talking(
        "stop-orphaned",
        |binary, spec| {
            let mut command = Command::new("sh");
            command.args(["-c", r#"exec 3<&0; "$0" batch "$1" <&3 3<&- & wait"#, binary]).arg(spec);
            command
        },
        |batch| send(batch.pid(), Signal::KILL),
    );
}

/// A system that answers nothing keeps the first SIGTERM waiting on the call.
#[test]
fn a_second_sigterm_ends_the_process_at_once() {
    let silent = UdpSocket::bind("127.0.0.1:0").expect("a socket that answers nothing");
    let dir = scratch("stop-twice");
    let case = held_case(&dir, "s9", "s10");
    let (spec, _) = cell_of(&dir, &case, "unanswered", silent.local_addr().expect("its address"));
    let mut batch = Batch::over(
        Command::new(env!("CARGO_BIN_EXE_pivot-replay")).arg("batch").arg(batch_spec(&dir)),
    );
    batch.say(&spec);
    silent.recv(&mut [0; 2048]).expect("the INVITE");
    send(batch.pid(), Signal::TERM);
    assert!(batch.silent_for(Duration::from_millis(300)), "the first waits for the call to end");
    send(batch.pid(), Signal::TERM);
    let status = batch.exited_within(Duration::from_secs(2));
    assert_eq!(status.code(), Some(143), "{status:?}");
}
