//! The `pivot-replay batch` process as a harness drives it: fed its cells at a pace, its
//! protocol lines read as they come, and what the run left.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::plain_batch::answers;

/// What a batch left: its protocol lines, its stderr, each cell's bundle and
/// how long it ran.
pub(crate) struct Ran {
    pub lines: Vec<serde_json::Value>,
    pub stderr: String,
    pub bundles: Vec<PathBuf>,
    pub took: Duration,
}

impl Ran {
    /// Each cell line's exit code, in the order the cells ended.
    pub fn exits(&self) -> Vec<i64> {
        self.lines
            .iter()
            .filter_map(|l| l.get("cell"))
            .map(|c| c["exit"].as_i64().unwrap())
            .collect()
    }

    /// Each cell's call on the wall clock, in Unix ms: from the instant its
    /// run started driving to the instant it settled (`timing.json`).
    pub fn calls(&self) -> Vec<(i64, i64)> {
        self.bundles
            .iter()
            .map(|out| {
                let text = std::fs::read_to_string(out.join("timing.json")).expect("timing.json");
                let timing: serde_json::Value = serde_json::from_str(&text).expect("its JSON");
                let start = timing["wall_started_at_ms"].as_i64().expect("its wall start");
                let settled = timing["settled_at_ms"].as_i64().expect("its settle");
                (start, start + settled)
            })
            .collect()
    }

    /// Whether every cell's call was up at one instant: the latest start is
    /// before the earliest settle.
    pub fn all_up_at_once(&self) -> bool {
        let calls = self.calls();
        let latest_start = calls.iter().map(|(start, _)| *start).max();
        let earliest_end = calls.iter().map(|(_, end)| *end).min();
        latest_start < earliest_end
    }

    /// The exit of cell `n`'s `cell` line.
    pub fn exit_of(&self, n: usize) -> i64 {
        let spec = format!("cell{n}.spec.json");
        self.lines
            .iter()
            .filter_map(|l| l.get("cell"))
            .find(|c| c["spec"].as_str().is_some_and(|s| s.ends_with(&spec)))
            .and_then(|c| c["exit"].as_i64())
            .expect("the cell's line")
    }

    /// How many messages cell `n`'s leg `leg` recorded going `dir` whose
    /// first line starts with `start` and whose CSeq names `method`.
    pub fn recorded(&self, n: usize, leg: &str, dir: &str, start: &str, method: &str) -> usize {
        let path = self.bundles[n].join("recording").join(format!("{leg}.jsonl"));
        let text = std::fs::read_to_string(&path).expect("the leg's recording");
        let cseq = format!(" {method}\r\n");
        text.lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("a JSON line"))
            .filter(|entry| entry["dir"] == dir)
            .filter_map(|entry| entry["raw"].as_str().map(str::to_string))
            .filter(|raw| {
                raw.starts_with(start)
                    && raw
                        .lines()
                        .any(|l| l.starts_with("CSeq:") && format!("{l}\r\n").ends_with(&cseq))
            })
            .count()
    }

    /// The recording's instant, in µs, of the first message cell `n`'s leg
    /// `leg` recorded going `dir` whose first line starts with `start`.
    pub fn first_at(&self, n: usize, leg: &str, dir: &str, start: &str) -> Option<u64> {
        let path = self.bundles[n].join("recording").join(format!("{leg}.jsonl"));
        let text = std::fs::read_to_string(&path).ok()?;
        text.lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("a JSON line"))
            .filter(|entry| entry["dir"] == dir)
            .find(|entry| entry["raw"].as_str().is_some_and(|raw| raw.starts_with(start)))
            .and_then(|entry| entry["at_us"].as_u64())
    }

    /// Whether each cell wrote one `settled` line, before its `cell` line.
    pub fn each_settled_before_its_cell_line(&self) -> bool {
        let spec_of = |key: &str, line: &serde_json::Value| {
            line.get(key).and_then(|l| l["spec"].as_str()).map(str::to_string)
        };
        let mut settled = Vec::new();
        for line in &self.lines {
            if let Some(spec) = spec_of("settled", line) {
                settled.push(spec);
            } else if let Some(spec) = spec_of("cell", line) {
                if settled.iter().filter(|s| **s == spec).count() != 1 {
                    return false;
                }
            }
        }
        settled.len() == self.bundles.len()
    }

    /// Whether every cell's `call` line passed.
    pub fn every_call_passed(&self) -> bool {
        self.bundles.iter().all(|out| answers(out).contains(&("call".into(), "pass".into())))
    }
}

/// How the harness feeds a batch its cells.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Pace {
    /// Every cell at once.
    AllAtOnce,
    /// One cell in flight: the next once the last one settled, or ended.
    OneSettledAtATime,
    /// As [`Pace::OneSettledAtATime`], each cell told to hang up as it
    /// settled, which ends its window there.
    OneHungUpAsItSettled,
    /// Each cell a run of its own: the batch's gates are asked as it ended, the next fed
    /// once they answer.
    ARunEach,
}

/// What writes the cells' run-spec paths on a batch's stdin, closing it once
/// every cell's `cell` line came, so the batch serves until then.
struct Feeder<'a> {
    stdin: Option<std::process::ChildStdin>,
    paths: &'a [String],
    fed: usize,
    ended: usize,
}

impl Feeder<'_> {
    /// `more` cells more fed, as many as are left.
    fn feed(&mut self, more: usize) {
        let upto = (self.fed + more).min(self.paths.len());
        while self.fed < upto {
            let stdin = self.stdin.as_mut().expect("stdin open");
            writeln!(stdin, "{}", self.paths[self.fed]).expect("a cell line");
            self.fed += 1;
        }
    }

    /// The cell of `line`, a `settled` line, told to hang up.
    fn hang_up(&mut self, line: &serde_json::Value) {
        let Some(spec) = spec_of(line, "settled") else { return };
        let order = serde_json::json!({ "hangup": { "specs": [spec] } });
        writeln!(self.stdin.as_mut().expect("stdin open"), "{order}").expect("a hangup line");
    }

    /// The batch's gates asked, where `line` is the last cell's `cell` line and another is
    /// to come.
    fn ask_gates(&mut self, line: &serde_json::Value) {
        if line.get("cell").is_none() || self.fed == self.paths.len() {
            return;
        }
        let order = serde_json::json!({ "gates": { "ask": self.fed } });
        writeln!(self.stdin.as_mut().expect("stdin open"), "{order}").expect("a gates line");
    }

    /// `line` read: stdin closed once it is the last cell's `cell` line.
    fn read(&mut self, line: &serde_json::Value) {
        if line.get("cell").is_some() {
            self.ended += 1;
        }
        if self.ended == self.paths.len() {
            self.stdin.take();
        }
    }

    /// Whether `line` frees the one place `pace` gives the cell fed last.
    fn frees(&self, pace: Pace, line: &serde_json::Value) -> bool {
        let last = self.paths.get(self.fed.wrapping_sub(1)).map(String::as_str);
        let of = |key: &str| line.get(key).and_then(|l| l["spec"].as_str());
        match pace {
            Pace::AllAtOnce => false,
            Pace::ARunEach => line.get("gates").is_some(),
            Pace::OneSettledAtATime | Pace::OneHungUpAsItSettled => {
                of("settled").or_else(|| of("cell")).is_some_and(|spec| Some(spec) == last)
            }
        }
    }
}

/// The batch-spec `spec` run by the `pivot-replay` process in `dir`, fed `specs` (each its
/// bundle and run-spec) at `pace`; `on_line` told each protocol line as it comes. What it
/// left, and its exit code.
pub(crate) fn fed(
    dir: &Path,
    spec: &serde_json::Value,
    specs: &[(PathBuf, serde_json::Value)],
    pace: Pace,
    on_line: &mut dyn FnMut(&serde_json::Value),
) -> (Ran, Option<i32>) {
    let started = Instant::now();
    let file = dir.join("batch-spec.json");
    std::fs::write(&file, spec.to_string()).expect("the batch-spec");
    let mut child = Command::new(env!("CARGO_BIN_EXE_pivot-replay"))
        .arg("batch")
        .arg(&file)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the batch process");
    let mut said = child.stderr.take().expect("its stderr");
    let said = std::thread::spawn(move || {
        let mut stderr = String::new();
        std::io::Read::read_to_string(&mut said, &mut stderr).map(|_| stderr)
    });
    let paths: Vec<String> = specs
        .iter()
        .map(|(out, run_spec)| {
            let path = out.with_extension("spec.json");
            std::fs::write(&path, run_spec.to_string()).expect("a run-spec");
            path.display().to_string()
        })
        .collect();
    let mut feeder = Feeder { stdin: child.stdin.take(), paths: &paths, fed: 0, ended: 0 };
    feeder.feed(if pace == Pace::AllAtOnce { paths.len() } else { 1 });
    let mut lines: Vec<serde_json::Value> = Vec::new();
    for line in BufReader::new(child.stdout.take().expect("its stdout")).lines() {
        let line: serde_json::Value =
            serde_json::from_str(&line.expect("a line")).expect("a JSON line");
        on_line(&line);
        if pace == Pace::OneHungUpAsItSettled {
            feeder.hang_up(&line);
        }
        if pace == Pace::ARunEach {
            feeder.ask_gates(&line);
        }
        if feeder.frees(pace, &line) {
            feeder.feed(1);
        }
        feeder.read(&line);
        lines.push(line);
    }
    let stderr = said.join().expect("its stderr's reader").expect("its stderr reads");
    let exit = child.wait().expect("it exits").code();
    let bundles = specs.iter().map(|(out, _)| out.clone()).collect();
    (Ran { lines, stderr, bundles, took: started.elapsed() }, exit)
}

/// The run-spec path a `key` line (`settled` or `cell`) names, where it is one.
pub(crate) fn spec_of<'a>(line: &'a serde_json::Value, key: &str) -> Option<&'a str> {
    line.get(key).and_then(|l| l["spec"].as_str())
}

/// Whether `line` is cell `n`'s `key` line.
pub(crate) fn is_line_of(line: &serde_json::Value, key: &str, n: usize) -> bool {
    spec_of(line, key).is_some_and(|spec| spec.ends_with(&format!("cell{n}.spec.json")))
}
