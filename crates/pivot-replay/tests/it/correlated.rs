//! `pivot-replay batch` on a hosted lane stating a correlation: a B2BUA the
//! test stands on real loopback UDP routes every call by its own
//! configuration to one called address fixed before the run, where the
//! batch's one multiplexer binds every cell's called party; each cell's
//! caller binds a socket of its own. The system dials the called address as
//! its Request-URI and keeps the To, so a cell's leg there is told apart by
//! the To user its dial carries.

use std::io::{BufRead, BufReader, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use b2bua_harness::{B2buaSut, HomeRoutes};
use layer_harness::TransportKind;
use loopback_ports::Kind;
use scenario_harness::Harness;
use sip_clock::Clock;
use sip_net::{RealSignalingNetwork, SignalingNetwork};

use crate::plain_batch::{answers, fixture, scratch};

/// The window each test's lane states, short of the 64·T1 default.
const WINDOW_MS: u64 = 300;

/// One cell of a batch: its fixture, and the number its callee is bound to
/// where the fixture dials a number.
struct Cell {
    fixture: &'static str,
    callee: Option<&'static str>,
}

/// What a batch left: its protocol lines, its stderr, each cell's bundle and
/// how long it ran.
struct Ran {
    lines: Vec<serde_json::Value>,
    stderr: String,
    bundles: Vec<PathBuf>,
    took: Duration,
}

impl Ran {
    /// Each cell line's exit code, in the order the cells ended.
    fn exits(&self) -> Vec<i64> {
        self.lines
            .iter()
            .filter_map(|l| l.get("cell"))
            .map(|c| c["exit"].as_i64().unwrap())
            .collect()
    }

    /// Whether each cell wrote one `settled` line, before its `cell` line.
    fn each_settled_before_its_cell_line(&self) -> bool {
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
    fn every_call_passed(&self) -> bool {
        self.bundles.iter().all(|out| answers(out).contains(&("call".into(), "pass".into())))
    }
}

/// `cells` run as one batch fed at `pace` on a lane whose correlation is
/// `correlation` (its window [`WINDOW_MS`] where it states none), against a
/// B2BUA routing every call to the lane's fixed called address.
fn run(name: &str, correlation: serde_json::Value, cells: &[Cell], pace: Pace) -> Ran {
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("a runtime");
    let net: Arc<dyn SignalingNetwork> = Arc::new(RealSignalingNetwork::new());
    let h = Harness::with_network_and_clock(
        name,
        net,
        Clock::system(),
        TransportKind::Live,
        Duration::from_secs(5),
    );
    let free =
        loopback_ports::free_addresses(&[Kind::Udp, Kind::Udp]).expect("free loopback addresses");
    let (ingress, called) = (free[0], free[1]);
    let routes = HomeRoutes::new("front").route("front", called, "front");
    let b2bua =
        rt.block_on(B2buaSut::route_by_home(routes).start(&h, "b2bua", &ingress.to_string()));
    let dir = scratch(name);
    let mut correlation = correlation;
    correlation["addresses"] = serde_json::json!([called.to_string()]);
    if correlation.get("window_ms").is_none() {
        correlation["window_ms"] = WINDOW_MS.into();
    }
    let started = Instant::now();
    let (lines, stderr, bundles) = rt.block_on(async {
        let specs: Vec<(PathBuf, serde_json::Value)> = cells
            .iter()
            .enumerate()
            .map(|(n, cell)| {
                let out = dir.join(format!("cell{n}"));
                let spec = run_spec(cell, &out, ingress, called);
                (out, spec)
            })
            .collect();
        tokio::task::spawn_blocking({
            let dir = dir.clone();
            move || batch(&dir, correlation, &specs, pace)
        })
        .await
        .expect("the batch ran")
    });
    let took = started.elapsed();
    rt.block_on(b2bua_harness::settle_until(|| b2bua.is_reaped()));
    drop(b2bua);
    drop(h);
    Ran { lines, stderr, bundles, took }
}

/// The run-spec of `cell` into `out`, its callee at the lane's fixed
/// address `called`, its caller on a loopback port of its own.
fn run_spec(cell: &Cell, out: &Path, ingress: SocketAddr, called: SocketAddr) -> serde_json::Value {
    let mut run = serde_json::json!({
        "timing_tolerance_ms": 200,
        "endpoint_addresses": { "caller": "127.0.0.2:0", "callee": called.to_string() }
    });
    if let Some(number) = cell.callee {
        run["identities"] = serde_json::json!({ "callee": { "e164": number } });
    }
    serde_json::json!({
        "case": fixture(cell.fixture),
        "out_dir": out,
        "lane": {
            "kind": "hosted", "name": "standing", "ingress": ingress.to_string(),
            "egress_endpoint": "callee", "routes_itself": true
        },
        "run": run
    })
}

/// How the harness feeds a batch its cells.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Pace {
    /// Every cell at once.
    AllAtOnce,
    /// One cell in flight: the next once the last one settled, or ended.
    OneSettledAtATime,
}

/// What writes the cells' run-spec paths on a batch's stdin, closing it
/// after the last.
struct Feeder<'a> {
    stdin: Option<std::process::ChildStdin>,
    paths: &'a [String],
    fed: usize,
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
        if self.fed == self.paths.len() {
            self.stdin.take();
        }
    }

    /// Whether `line` frees the one place `pace` gives the cell fed last.
    fn frees(&self, pace: Pace, line: &serde_json::Value) -> bool {
        let last = self.paths.get(self.fed.wrapping_sub(1)).map(String::as_str);
        let of = |key: &str| line.get(key).and_then(|l| l["spec"].as_str());
        match pace {
            Pace::AllAtOnce => false,
            Pace::OneSettledAtATime => {
                of("settled").or_else(|| of("cell")).is_some_and(|spec| Some(spec) == last)
            }
        }
    }
}

/// The batch's protocol lines, its stderr and each cell's bundle once it
/// ran `specs` (each its bundle and run-spec), fed at `pace`, on a lane
/// stating `correlation`.
fn batch(
    dir: &Path,
    correlation: serde_json::Value,
    specs: &[(PathBuf, serde_json::Value)],
    pace: Pace,
) -> (Vec<serde_json::Value>, String, Vec<PathBuf>) {
    let spec = dir.join("batch-spec.json");
    let batch =
        serde_json::json!({ "lane": "standing", "work_dir": dir, "correlation": correlation });
    std::fs::write(&spec, batch.to_string()).expect("the batch-spec");
    let mut child = Command::new(env!("CARGO_BIN_EXE_pivot-replay"))
        .arg("batch")
        .arg(&spec)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the batch process");
    let paths: Vec<String> = specs
        .iter()
        .map(|(out, run_spec)| {
            let path = out.with_extension("spec.json");
            std::fs::write(&path, run_spec.to_string()).expect("a run-spec");
            path.display().to_string()
        })
        .collect();
    let mut feeder = Feeder { stdin: child.stdin.take(), paths: &paths, fed: 0 };
    feeder.feed(if pace == Pace::AllAtOnce { paths.len() } else { 1 });
    let mut lines: Vec<serde_json::Value> = Vec::new();
    for line in BufReader::new(child.stdout.take().expect("its stdout")).lines() {
        let line: serde_json::Value =
            serde_json::from_str(&line.expect("a line")).expect("a JSON line");
        if feeder.frees(pace, &line) {
            feeder.feed(1);
        }
        lines.push(line);
    }
    let mut stderr = String::new();
    std::io::Read::read_to_string(&mut child.stderr.take().expect("its stderr"), &mut stderr)
        .expect("its stderr reads");
    assert!(child.wait().expect("it exits").success(), "{stderr}");
    (lines, stderr, specs.iter().map(|(out, _)| out.clone()).collect())
}

#[test]
fn cells_dialling_their_own_numbers_pass_at_once_on_one_fixed_called_address() {
    let cells = [
        Cell { fixture: "alice-dials-a-number", callee: Some("5550101") },
        Cell { fixture: "alice-dials-a-number", callee: Some("5550102") },
        Cell { fixture: "alice-dials-a-number", callee: Some("5550103") },
    ];
    let ran = run(
        "correlated-at-once",
        serde_json::json!({ "strategy": "to-user" }),
        &cells,
        Pace::AllAtOnce,
    );

    assert_eq!(ran.exits(), [0, 0, 0], "{:?}\n{}", ran.lines, ran.stderr);
    assert!(ran.every_call_passed(), "{}", ran.stderr);
    assert!(!ran.stderr.contains("correlated to no cell"), "{}", ran.stderr);
}

/// Fed one cell in flight, the next once the last one settled, a batch whose
/// cells hold a window pays it once, at its tail: each cell says it settled
/// before its `cell` line, and the batch's wall time with the window is
/// short of the same batch's with none by about one window, never one per
/// cell.
#[test]
#[ignore = "slow lane: real clock >= 1 s"]
fn a_cell_in_its_window_frees_its_place_so_the_batch_pays_one_window_at_its_tail() {
    const WINDOW_MS: u64 = 1500;
    let cells = [
        Cell { fixture: "alice-dials-a-number", callee: Some("5550111") },
        Cell { fixture: "alice-dials-a-number", callee: Some("5550112") },
        Cell { fixture: "alice-dials-a-number", callee: Some("5550113") },
    ];
    let paced = |name: &str, window_ms: u64| {
        let correlation = serde_json::json!({ "strategy": "to-user", "window_ms": window_ms });
        run(name, correlation, &cells, Pace::OneSettledAtATime)
    };
    let unheld = paced("correlated-paced-unheld", 0);
    let held = paced("correlated-paced-held", WINDOW_MS);
    eprintln!("wall time: window 0 ms {:?}, window {WINDOW_MS} ms {:?}", unheld.took, held.took);

    for ran in [&unheld, &held] {
        assert_eq!(ran.exits(), [0, 0, 0], "{:?}\n{}", ran.lines, ran.stderr);
        assert!(ran.every_call_passed(), "{}", ran.stderr);
        assert!(ran.each_settled_before_its_cell_line(), "{:?}", ran.lines);
    }
    let window = Duration::from_millis(WINDOW_MS);
    assert!(held.took >= window, "the batch ended before a window passed: {:?}", held.took);
    assert!(
        held.took < unheld.took + 2 * window,
        "the window cost {:?} over {:?}: more than once",
        held.took.saturating_sub(unheld.took),
        unheld.took
    );
}

#[test]
fn cells_dialling_one_number_take_their_turns_and_each_passes() {
    let cells = [
        Cell { fixture: "alice-calls-bob", callee: None },
        Cell { fixture: "alice-calls-bob", callee: None },
    ];
    let ran = run(
        "correlated-in-turn",
        serde_json::json!({ "strategy": "to-user" }),
        &cells,
        Pace::AllAtOnce,
    );

    assert_eq!(ran.exits(), [0, 0], "{:?}\n{}", ran.lines, ran.stderr);
    assert!(ran.every_call_passed(), "{}", ran.stderr);
    assert!(ran.took < Duration::from_secs(20), "the second cell waited {:?}", ran.took);
}
