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

    /// Whether every cell's `call` line passed.
    fn every_call_passed(&self) -> bool {
        self.bundles.iter().all(|out| answers(out).contains(&("call".into(), "pass".into())))
    }
}

/// `cells` run as one batch on a lane whose correlation is `correlation`,
/// against a B2BUA routing every call to the lane's fixed called address.
fn run(name: &str, correlation: serde_json::Value, cells: &[Cell]) -> Ran {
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
    correlation["window_ms"] = WINDOW_MS.into();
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
            move || batch(&dir, correlation, &specs)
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

/// The batch's protocol lines, its stderr and each cell's bundle once it
/// ran `specs` (each its bundle and run-spec) on a lane stating
/// `correlation`.
fn batch(
    dir: &Path,
    correlation: serde_json::Value,
    specs: &[(PathBuf, serde_json::Value)],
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
    {
        let mut stdin = child.stdin.take().expect("its stdin");
        for (out, run_spec) in specs {
            let path = out.with_extension("spec.json");
            std::fs::write(&path, run_spec.to_string()).expect("a run-spec");
            writeln!(stdin, "{}", path.display()).expect("a cell line");
        }
    }
    let lines = BufReader::new(child.stdout.take().expect("its stdout"))
        .lines()
        .map(|line| serde_json::from_str(&line.expect("a line")).expect("a JSON line"))
        .collect();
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
    let ran = run("correlated-at-once", serde_json::json!({ "strategy": "to-user" }), &cells);

    assert_eq!(ran.exits(), [0, 0, 0], "{:?}\n{}", ran.lines, ran.stderr);
    assert!(ran.every_call_passed(), "{}", ran.stderr);
    assert!(!ran.stderr.contains("correlated to no cell"), "{}", ran.stderr);
}

#[test]
fn cells_dialling_one_number_take_their_turns_and_each_passes() {
    let cells = [
        Cell { fixture: "alice-calls-bob", callee: None },
        Cell { fixture: "alice-calls-bob", callee: None },
    ];
    let ran = run("correlated-in-turn", serde_json::json!({ "strategy": "to-user" }), &cells);

    assert_eq!(ran.exits(), [0, 0], "{:?}\n{}", ran.lines, ran.stderr);
    assert!(ran.every_call_passed(), "{}", ran.stderr);
    assert!(ran.took < Duration::from_secs(20), "the second cell waited {:?}", ran.took);
}
