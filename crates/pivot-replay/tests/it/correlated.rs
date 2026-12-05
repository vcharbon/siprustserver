//! `pivot-replay batch` on a hosted lane stating a correlation: a B2BUA the
//! test stands on real loopback UDP routes every call by its own
//! configuration to one called address fixed before the run, where the
//! batch's one multiplexer binds every cell's called party; each cell's
//! caller binds a socket of its own. The system keeps the To and every
//! header it does not own, dials the called address as its Request-URI or
//! keeps the caller's ([`System`]), and writes a Call-ID of its own, the
//! caller's behind a leg number (`1-<Call-ID>`).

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

/// The Request-URI the stand-in system dials a call's called party with.
#[derive(Clone, Copy)]
enum System {
    /// The called address, with no user.
    DialsTheAddress,
    /// The caller's, its user the number the cell dialled.
    KeepsTheRequestUri,
}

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

    /// Each cell's call on the wall clock, in Unix ms: from the instant its
    /// run started driving to the instant it settled (`timing.json`).
    fn calls(&self) -> Vec<(i64, i64)> {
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
    fn all_up_at_once(&self) -> bool {
        let calls = self.calls();
        let latest_start = calls.iter().map(|(start, _)| *start).max();
        let earliest_end = calls.iter().map(|(_, end)| *end).min();
        latest_start < earliest_end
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
/// B2BUA routing every call to the lane's fixed called address, dialled as
/// `system` says.
fn run(
    name: &str,
    correlation: serde_json::Value,
    cells: &[Cell],
    pace: Pace,
    system: System,
) -> Ran {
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
    let routes = match system {
        System::DialsTheAddress => routes,
        System::KeepsTheRequestUri => routes.keeping_ruri(),
    };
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

/// Three cells, each dialling a number of its own.
fn numbered(numbers: [&'static str; 3]) -> [Cell; 3] {
    numbers.map(|number| Cell { fixture: "alice-dials-a-number", callee: Some(number) })
}

/// Three cells, each dialling the one same party.
fn alike() -> [Cell; 3] {
    std::array::from_fn(|_| Cell { fixture: "alice-calls-bob", callee: None })
}

/// `ran`'s three cells passed with their calls up at one instant, and no
/// datagram reached no cell.
fn assert_passed_at_once(ran: &Ran) {
    assert_eq!(ran.exits(), [0, 0, 0], "{:?}\n{}", ran.lines, ran.stderr);
    assert!(ran.every_call_passed(), "{}", ran.stderr);
    assert!(ran.all_up_at_once(), "the calls did not overlap: {:?}", ran.calls());
    assert!(!ran.stderr.contains("correlated to no cell"), "{}", ran.stderr);
}

#[test]
fn cells_dialling_their_own_numbers_pass_at_once_on_one_fixed_called_address() {
    let ran = run(
        "correlated-at-once",
        serde_json::json!({ "strategy": "to-user" }),
        &numbered(["5550101", "5550102", "5550103"]),
        Pace::AllAtOnce,
        System::DialsTheAddress,
    );

    assert_passed_at_once(&ran);
}

#[test]
fn cells_told_apart_by_the_user_they_dial_pass_at_once_through_a_system_keeping_the_request_uri() {
    let ran = run(
        "correlated-ruri-user",
        serde_json::json!({ "strategy": "ruri-user" }),
        &numbered(["5550121", "5550122", "5550123"]),
        Pace::AllAtOnce,
        System::KeepsTheRequestUri,
    );

    assert_passed_at_once(&ran);
}

#[test]
fn cells_dialling_one_party_told_apart_by_a_relayed_header_pass_at_once() {
    let ran = run(
        "correlated-header",
        serde_json::json!({ "strategy": "header", "name": "X-Cell-Token" }),
        &alike(),
        Pace::AllAtOnce,
        System::DialsTheAddress,
    );

    assert_passed_at_once(&ran);
}

#[test]
fn cells_dialling_one_party_told_apart_by_a_relayed_header_pass_at_once_keeping_the_request_uri() {
    let ran = run(
        "correlated-header-ruri",
        serde_json::json!({ "strategy": "header", "name": "X-Cell-Token" }),
        &alike(),
        Pace::AllAtOnce,
        System::KeepsTheRequestUri,
    );

    assert_passed_at_once(&ran);
}

#[test]
fn cells_dialling_one_party_told_apart_by_the_call_id_the_system_derives_pass_at_once() {
    let ran = run(
        "correlated-call-id",
        serde_json::json!({ "strategy": "call-id", "extract": "^\\d+-(.+)$" }),
        &alike(),
        Pace::AllAtOnce,
        System::DialsTheAddress,
    );

    assert_passed_at_once(&ran);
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
    let cells = numbered(["5550111", "5550112", "5550113"]);
    let paced = |name: &str, window_ms: u64| {
        let correlation = serde_json::json!({ "strategy": "to-user", "window_ms": window_ms });
        run(name, correlation, &cells, Pace::OneSettledAtATime, System::DialsTheAddress)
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

/// Two cells dialling one number hold one key: the second's call starts only
/// once the first's window passed, its wait before its run, so neither
/// fails and the second's run lasts as the first's did.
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
        System::DialsTheAddress,
    );

    assert_eq!(ran.exits(), [0, 0], "{:?}\n{}", ran.lines, ran.stderr);
    assert!(ran.every_call_passed(), "{}", ran.stderr);
    let mut calls = ran.calls();
    calls.sort_unstable();
    let [(_, first_settled), (second_start, second_settled)] = calls[..] else {
        panic!("two calls: {calls:?}")
    };
    let first_ran = first_settled - calls[0].0;
    let second_ran = second_settled - second_start;
    assert!(
        second_start >= first_settled + i64::try_from(WINDOW_MS).expect("a window in ms"),
        "the second call started at {second_start}, the first settled at {first_settled}"
    );
    assert!(
        second_ran < first_ran + i64::try_from(WINDOW_MS).expect("a window in ms"),
        "the second cell's run lasted {second_ran} ms, the first's {first_ran} ms: its wait was charged"
    );
}
