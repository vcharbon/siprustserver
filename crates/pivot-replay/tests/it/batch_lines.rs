//! A `pivot-replay batch` process a test speaks its lines with, every read
//! bounded so that a line that never comes fails its test instead of hanging
//! it, and the cell whose call holds where its script asks an `inject`.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use crate::plain_batch::{fixture, run_spec_at};

/// The action the held cells' `inject` names.
pub(crate) const ACTION: &str = "operation:restart-worker";

/// How long [`Batch::line`] waits: above every bound a batch holds a line to.
const PATIENCE: Duration = Duration::from_secs(120);

/// The `alice-calls-bob` case with an `inject` of [`ACTION`] once the step
/// `after` completed, the step `before` ordered after it, as a case directory
/// under `dir`. The call holds there until the inject is answered.
pub(crate) fn held_case(dir: &Path, after: &str, before: &str) -> PathBuf {
    let source = fixture("alice-calls-bob");
    let case = dir.join("case");
    std::fs::create_dir_all(case.join("resources")).expect("the case directory");
    for entry in std::fs::read_dir(source.join("resources")).expect("the fixture's resources") {
        let entry = entry.expect("a resource");
        std::fs::copy(entry.path(), case.join("resources").join(entry.file_name()))
            .expect("a resource copied");
    }
    let text = std::fs::read_to_string(source.join("scenario.json")).expect("the scenario");
    let mut document: serde_json::Value = serde_json::from_str(&text).expect("a JSON document");
    let flow = document["flow"].as_array_mut().expect("a flow");
    let at = flow.iter().position(|node| node["id"] == before).expect("the step held back");
    flow[at]["after"] = serde_json::json!(["i1"]);
    flow.insert(
        at,
        serde_json::json!({ "id": "i1", "op": "inject", "action": ACTION, "after": [after] }),
    );
    std::fs::write(case.join("scenario.json"), document.to_string()).expect("the scenario written");
    case
}

/// The cell named `name` under `dir`, of the case at `case`, against the
/// system at `ingress`: its run-spec's path and its bundle's.
pub(crate) fn cell_of(
    dir: &Path,
    case: &Path,
    name: &str,
    ingress: SocketAddr,
) -> (String, PathBuf) {
    let out = dir.join(name);
    let spec = out.with_extension("spec.json");
    std::fs::write(&spec, run_spec_at(case, "hosted", ingress, &out).to_string())
        .expect("a run-spec");
    (spec.display().to_string(), out)
}

/// A batch process on the hosted lane, its stdin held, its lines read by a
/// thread of their own.
pub(crate) struct Batch {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<String>,
    /// Its `calls` lines, apart from the others: they come beside them.
    states: Receiver<serde_json::Value>,
}

impl Batch {
    /// The batch of `dir`, its end reading the system's `/metrics` at
    /// `metrics`, its ready line read.
    pub(crate) fn stand(dir: &Path, metrics: SocketAddr) -> Batch {
        let spec = Batch::spec(
            dir,
            serde_json::json!({
                "lane": "hosted", "metrics": metrics.to_string(), "work_dir": dir
            }),
        );
        Batch::over(Command::new(env!("CARGO_BIN_EXE_pivot-replay")).arg("batch").arg(spec))
    }

    /// The batch-spec `spec` written under `dir`.
    pub(crate) fn spec(dir: &Path, spec: serde_json::Value) -> PathBuf {
        let path = dir.join("batch-spec.json");
        std::fs::write(&path, spec.to_string()).expect("the batch-spec");
        path
    }

    /// The batch `command` runs, its ready line read.
    pub(crate) fn over(command: &mut Command) -> Batch {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("the batch process");
        let stdin = child.stdin.take();
        let stdout = BufReader::new(child.stdout.take().expect("its stdout"));
        let (said, lines) = std::sync::mpsc::channel();
        let (stated, states) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for line in stdout.lines().map_while(Result::ok) {
                if line.starts_with(r#"{"calls""#) {
                    let _ = stated.send(serde_json::from_str(&line).expect("a JSON line"));
                } else if said.send(line).is_err() {
                    return;
                }
            }
        });
        let batch = Batch { child, stdin, lines, states };
        let ready = batch.line();
        assert!(ready["ready"].is_object(), "the ready line first: {ready}");
        batch
    }

    /// The process the test started.
    pub(crate) fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Writes `line` on the batch's stdin.
    pub(crate) fn say(&mut self, line: &str) {
        let stdin = self.stdin.as_mut().expect("stdin open");
        writeln!(stdin, "{line}").expect("a line written");
        stdin.flush().expect("flushed");
    }

    /// The next protocol line, a `calls` one apart ([`Batch::state_of`]).
    pub(crate) fn line(&self) -> serde_json::Value {
        self.line_within(PATIENCE).expect("a line before the batch's lines ended")
    }

    /// The next protocol line, `None` once the batch's lines ended; fails the
    /// test where neither comes within `within`.
    pub(crate) fn line_within(&self, within: Duration) -> Option<serde_json::Value> {
        match self.lines.recv_timeout(within) {
            Ok(line) => Some(serde_json::from_str(&line).expect("a JSON line")),
            Err(RecvTimeoutError::Disconnected) => None,
            Err(RecvTimeoutError::Timeout) => panic!("the batch wrote no line within {within:?}"),
        }
    }

    /// The state its next `calls` line gives the calls of the cell `spec`.
    pub(crate) fn state_of(&self, spec: &str) -> String {
        let line = self.states.recv_timeout(PATIENCE).expect("a calls line");
        assert_eq!(line["calls"]["spec"], spec, "{line}");
        line["calls"]["state"].as_str().expect("a state").to_string()
    }

    /// Whether the batch writes nothing for `span`, its lines still open.
    pub(crate) fn silent_for(&self, span: Duration) -> bool {
        matches!(self.lines.recv_timeout(span), Err(RecvTimeoutError::Timeout))
    }

    /// How the process exited; fails the test where it runs on past `within`.
    pub(crate) fn exited_within(&mut self, within: Duration) -> ExitStatus {
        let deadline = Instant::now() + within;
        loop {
            if let Some(status) = self.child.try_wait().expect("the process's state") {
                return status;
            }
            assert!(Instant::now() < deadline, "the batch still runs after {within:?}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Closes stdin; each cell line by run-spec, and the end line, once the
    /// batch ended.
    pub(crate) fn end(mut self) -> (BTreeMap<String, serde_json::Value>, serde_json::Value) {
        self.stdin = None;
        let mut cells = BTreeMap::new();
        let end = loop {
            let line = self.line();
            if let Some(cell) = line.get("cell") {
                let spec = cell["spec"].as_str().expect("the cell's run-spec").to_string();
                cells.insert(spec, cell.clone());
                continue;
            }
            assert!(line["end"].is_object(), "a cell line or the end line: {line}");
            break line["end"].clone();
        };
        assert!(self.child.wait().expect("it exits").success());
        (cells, end)
    }
}

impl Drop for Batch {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
