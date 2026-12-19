//! `pivot-replay batch` on a hosted lane stating a correlation: a B2BUA the
//! test stands on real loopback UDP routes every call by its own
//! configuration to one called address fixed before the run, where the
//! batch's one multiplexer binds every cell's called party; each cell's
//! caller binds a socket of its own. The system keeps the To and every
//! header it does not own, dials the called address as its Request-URI or
//! keeps the caller's ([`System`]), and writes a Call-ID of its own, the
//! caller's behind a leg number (`1-<Call-ID>`); or a stateless proxy that
//! keeps the Call-ID stands in its place.

use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use b2bua_harness::{B2buaSut, HomeRoutes};
use layer_harness::TransportKind;
use loopback_ports::Kind;
use scenario_harness::Harness;
use sip_clock::Clock;
use sip_net::{RealSignalingNetwork, SignalingNetwork};
use sip_net_testkit::RecordingSignalingNetwork;

use crate::plain_batch::{answers, fixture, scratch};

mod call_id_kept;
mod outside_dialog;

/// The window each test's lane states, short of the 64·T1 default.
const WINDOW_MS: u64 = 300;

/// The Request-URI the stand-in system dials a call's called party with.
#[derive(Clone, Copy)]
enum System {
    /// The called address, with no user.
    DialsTheAddress,
    /// The caller's, its user the number the cell dialled.
    KeepsTheRequestUri,
    /// The caller's, relayed with its Call-ID by a stateless proxy
    /// ([`call_id_kept::Proxy`]).
    KeepsTheCallId,
}

/// One cell of a batch: its case, and the number its callee is bound to
/// where the case dials a number.
struct Cell {
    case: PathBuf,
    callee: Option<&'static str>,
}

impl Cell {
    /// A cell of the fixture `name`.
    fn of(name: &str, callee: Option<&'static str>) -> Self {
        Cell { case: fixture(name), callee }
    }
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

    /// The exit of cell `n`'s `cell` line.
    fn exit_of(&self, n: usize) -> i64 {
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
    fn recorded(&self, n: usize, leg: &str, dir: &str, start: &str, method: &str) -> usize {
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
    fn first_at(&self, n: usize, leg: &str, dir: &str, start: &str) -> Option<u64> {
        let path = self.bundles[n].join("recording").join(format!("{leg}.jsonl"));
        let text = std::fs::read_to_string(&path).ok()?;
        text.lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("a JSON line"))
            .filter(|entry| entry["dir"] == dir)
            .find(|entry| entry["raw"].as_str().is_some_and(|raw| raw.starts_with(start)))
            .and_then(|entry| entry["at_us"].as_u64())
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
    run_scripted(name, correlation, cells, pace, system, &mut |_, _, _| {}).0
}

/// [`run`], with `script` told each protocol line as it comes, beside the
/// probe the test sends from as the system and the harness the system sends
/// through; and every datagram the called address sent the probe.
fn run_scripted(
    name: &str,
    correlation: serde_json::Value,
    cells: &[Cell],
    pace: Pace,
    system: System,
    script: &mut dyn FnMut(&serde_json::Value, &Probe, &Harness),
) -> (Ran, Vec<Vec<u8>>) {
    run_driven(name, correlation, cells, pace, system, script, &|_, _| {})
}

/// [`run_scripted`], with `during` run beside the batch from its start, on a
/// thread of its own, until it returns or the batch ended, told the probe
/// and what the system sent so far.
fn run_driven(
    name: &str,
    correlation: serde_json::Value,
    cells: &[Cell],
    pace: Pace,
    system: System,
    script: &mut dyn FnMut(&serde_json::Value, &Probe, &Harness),
    during: &(dyn Fn(&Probe, &RecordingSignalingNetwork) + Sync),
) -> (Ran, Vec<Vec<u8>>) {
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("a runtime");
    let net: Arc<dyn SignalingNetwork> = Arc::new(RealSignalingNetwork::new());
    let h = Harness::with_network_and_clock(
        name,
        net,
        Clock::system(),
        TransportKind::Live,
        Duration::from_secs(5),
    );
    let free = loopback_ports::free_addresses(&[Kind::Udp, Kind::Udp, Kind::Udp])
        .expect("free loopback addresses");
    let (ingress, called) = (free[0], free[1]);
    let probe = Probe::bind(free[2], called);
    let routes = HomeRoutes::new("front").route("front", called, "front");
    let routes = match system {
        System::DialsTheAddress | System::KeepsTheCallId => routes,
        System::KeepsTheRequestUri => routes.keeping_ruri(),
    };
    let proxy = matches!(system, System::KeepsTheCallId)
        .then(|| call_id_kept::Proxy::start(ingress, called));
    let b2bua = proxy.is_none().then(|| {
        rt.block_on(B2buaSut::route_by_home(routes).start(&h, "b2bua", &ingress.to_string()))
    });
    let dir = scratch(name);
    let mut correlation = correlation;
    correlation["addresses"] = serde_json::json!([called.to_string()]);
    if correlation.get("window_ms").is_none() {
        correlation["window_ms"] = WINDOW_MS.into();
    }
    let specs: Vec<(PathBuf, serde_json::Value)> = cells
        .iter()
        .enumerate()
        .map(|(n, cell)| {
            let out = dir.join(format!("cell{n}"));
            let spec = run_spec(cell, &out, ingress, called);
            (out, spec)
        })
        .collect();
    let started = Instant::now();
    let wire = h.recording();
    let (lines, stderr, bundles) = std::thread::scope(|scope| {
        scope.spawn(|| probe.pump());
        scope.spawn(|| during(&probe, &wire));
        let _stop = StopOnDrop(&probe);
        batch(&dir, correlation, &specs, pace, &mut |line| script(line, &probe, &h))
    });
    let took = started.elapsed();
    if let Some(b2bua) = b2bua {
        rt.block_on(b2bua_harness::settle_until(|| b2bua.is_reaped()));
    }
    drop(proxy);
    drop(h);
    (Ran { lines, stderr, bundles, took }, probe.answers())
}

/// Stops its probe's pump when dropped, a panic's unwinding included.
struct StopOnDrop<'a>(&'a Probe);

impl Drop for StopOnDrop<'_> {
    fn drop(&mut self) {
        self.0.stop();
    }
}

/// Whether `raw` starts with `start` and its To names `user`.
fn names(raw: &[u8], start: &str, user: &str) -> bool {
    let text = String::from_utf8_lossy(raw);
    text.starts_with(start)
        && text.lines().any(|l| l.starts_with("To:") && l.contains(&format!(":{user}@")))
}

/// The last request with `method` the system sent `to` whose To names
/// `user`, as the harness recorded its sends.
fn last_sent(h: &Harness, to: SocketAddr, method: &str, user: &str) -> Option<Vec<u8>> {
    last_on(&h.recording(), to, method, user)
}

/// [`last_sent`], read on the harness's recording `wire`.
fn last_on(
    wire: &RecordingSignalingNetwork,
    to: SocketAddr,
    method: &str,
    user: &str,
) -> Option<Vec<u8>> {
    sip_net_testkit::audit_wire_entries(&wire.channel().snapshot())
        .into_iter()
        .rev()
        .filter(|entry| entry.to == to)
        .map(|entry| entry.raw)
        .find(|raw| names(raw, &format!("{method} "), user))
}

/// How many of `datagrams` start with `start` and name `user` in their To.
fn answered(datagrams: &[Vec<u8>], start: &str, user: &str) -> usize {
    datagrams.iter().filter(|raw| names(raw, start, user)).count()
}

/// A socket the test plays the system from: what it sends goes to the fixed
/// called address, and what the called address sends it is kept.
struct Probe {
    socket: UdpSocket,
    called: SocketAddr,
    answers: Mutex<Vec<Vec<u8>>>,
    stopped: AtomicBool,
}

impl Probe {
    /// How long one wait for a datagram lasts before the pump looks at its
    /// stop.
    const POLL: Duration = Duration::from_millis(20);

    fn bind(at: SocketAddr, called: SocketAddr) -> Self {
        let socket = UdpSocket::bind(at).expect("the probe's socket");
        socket.set_read_timeout(Some(Self::POLL)).expect("its read timeout");
        Probe { socket, called, answers: Mutex::default(), stopped: AtomicBool::new(false) }
    }

    fn addr(&self) -> SocketAddr {
        self.socket.local_addr().expect("its address")
    }

    /// Each datagram the probe receives kept, until [`Probe::stop`].
    fn pump(&self) {
        let mut buf = vec![0u8; 65_536];
        while !self.stopped.load(Ordering::SeqCst) {
            let Ok((len, _)) = self.socket.recv_from(&mut buf) else { continue };
            self.answers.lock().expect("the answers").push(buf[..len].to_vec());
        }
    }

    fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
    }

    fn stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    /// `datagram` sent to the called address.
    fn send(&self, datagram: &[u8]) {
        self.socket.send_to(datagram, self.called).expect("a send to the called address");
    }

    fn answers(&self) -> Vec<Vec<u8>> {
        self.answers.lock().expect("the answers").clone()
    }

    /// Wait, a second at most, until the probe received `count` datagrams.
    fn await_answers(&self, count: usize) {
        let until = Instant::now() + Duration::from_secs(1);
        while self.answers.lock().expect("the answers").len() < count && Instant::now() < until {
            std::thread::sleep(Self::POLL);
        }
    }
}

/// A new request in the dialog of `request`, one the system sent: an INFO
/// with a CSeq past it, its one Via the probe at `via`, so its answer comes
/// back to the probe.
fn info_in_dialog_of(request: &[u8], via: SocketAddr) -> Vec<u8> {
    let text = String::from_utf8_lossy(request);
    let mut lines = vec![format!("INFO {} SIP/2.0", text.split(' ').nth(1).expect("its URI"))];
    lines.push(format!("Via: SIP/2.0/UDP {via};branch=z9hG4bK-probe-info"));
    let mut cseq = 0u32;
    for line in text.lines().skip(1).take_while(|l| !l.is_empty()) {
        let (name, value) = line.split_once(':').unwrap_or_default();
        match name.to_ascii_lowercase().as_str() {
            "from" | "to" | "call-id" | "max-forwards" => lines.push(line.to_string()),
            "cseq" => {
                cseq = value.split_whitespace().next().and_then(|n| n.parse().ok()).unwrap_or(0)
            }
            _ => {}
        }
    }
    lines.push(format!("CSeq: {} INFO", cseq + 1));
    lines.push("Content-Length: 0".to_string());
    format!("{}\r\n\r\n", lines.join("\r\n")).into_bytes()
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
        "case": cell.case,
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
            Pace::OneSettledAtATime => {
                of("settled").or_else(|| of("cell")).is_some_and(|spec| Some(spec) == last)
            }
        }
    }
}

/// The batch's protocol lines, its stderr and each cell's bundle once it
/// ran `specs` (each its bundle and run-spec), fed at `pace`, on a lane
/// stating `correlation`; `on_line` told each line as it comes.
fn batch(
    dir: &Path,
    correlation: serde_json::Value,
    specs: &[(PathBuf, serde_json::Value)],
    pace: Pace,
    on_line: &mut dyn FnMut(&serde_json::Value),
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
    let mut feeder = Feeder { stdin: child.stdin.take(), paths: &paths, fed: 0, ended: 0 };
    feeder.feed(if pace == Pace::AllAtOnce { paths.len() } else { 1 });
    let mut lines: Vec<serde_json::Value> = Vec::new();
    for line in BufReader::new(child.stdout.take().expect("its stdout")).lines() {
        let line: serde_json::Value =
            serde_json::from_str(&line.expect("a line")).expect("a JSON line");
        on_line(&line);
        if feeder.frees(pace, &line) {
            feeder.feed(1);
        }
        feeder.read(&line);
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
    numbers.map(|number| Cell::of("alice-dials-a-number", Some(number)))
}

/// Three cells, each dialling the one same party.
fn alike() -> [Cell; 3] {
    std::array::from_fn(|_| Cell::of("alice-calls-bob", None))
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
/// once the first's call settled and its window, opened at the start of its
/// settle, passed, its wait before its run, so neither fails and the
/// second's run lasts as the first's did.
#[test]
#[ignore = "slow lane: real clock >= 1 s"]
fn cells_dialling_one_number_take_their_turns_and_each_passes() {
    let cells = [Cell::of("alice-calls-bob", None), Cell::of("alice-calls-bob", None)];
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
    let [(first_start, first_settled), (second_start, second_settled)] = calls[..] else {
        panic!("two calls: {calls:?}")
    };
    let first_ran = first_settled - first_start;
    let second_ran = second_settled - second_start;
    assert!(
        second_start >= first_settled
            && second_start >= first_start + i64::try_from(WINDOW_MS).expect("a window in ms"),
        "the second call started at {second_start}, the first started at {first_start} and settled at {first_settled}"
    );
    assert!(
        second_ran < first_ran + i64::try_from(WINDOW_MS).expect("a window in ms"),
        "the second cell's run lasted {second_ran} ms, the first's {first_ran} ms: its wait was charged"
    );
}

/// The run-spec path a `key` line (`settled` or `cell`) names, where it is one.
fn spec_of<'a>(line: &'a serde_json::Value, key: &str) -> Option<&'a str> {
    line.get(key).and_then(|l| l["spec"].as_str())
}

/// Whether `line` is cell `n`'s `key` line.
fn is_line_of(line: &serde_json::Value, key: &str, n: usize) -> bool {
    spec_of(line, key).is_some_and(|spec| spec.ends_with(&format!("cell{n}.spec.json")))
}

/// The system's BYE sent again once the first cell settled, in its window,
/// is recorded in that cell alone, an absorbed retransmission that fails
/// nothing; sent once more after the cell ended, it reaches no cell: the
/// hold-back answers that one 200, the batch logs it with its key, and the
/// cell's verdict is untouched.
#[test]
fn a_bye_sent_again_in_the_window_is_recorded_in_its_cell_and_after_it_the_hold_back_answers_it() {
    let mut after_window: Vec<Vec<u8>> = Vec::new();
    let (ran, _) = run_scripted(
        "correlated-bye-again",
        serde_json::json!({ "strategy": "to-user" }),
        &numbered(["5550151", "5550152", "5550153"]),
        Pace::AllAtOnce,
        System::DialsTheAddress,
        &mut |line, probe, h| {
            let ended = is_line_of(line, "cell", 0);
            if is_line_of(line, "settled", 0) || ended {
                let heard = probe.answers().len();
                let bye = last_sent(h, probe.called, "BYE", "5550151").expect("the system's BYE");
                probe.send(&bye);
                if ended {
                    probe.await_answers(heard + 1);
                    after_window = probe.answers().split_off(heard);
                }
            }
        },
    );

    assert_eq!(ran.exits(), [0, 0, 0], "{:?}\n{}", ran.lines, ran.stderr);
    assert_eq!(ran.recorded(0, "B", "in", "BYE ", "BYE"), 2, "{}", ran.stderr);
    assert_eq!(answered(&after_window, "SIP/2.0 200 OK", "5550151"), 1, "the hold-back's 200");
    for other in [1, 2] {
        assert_eq!(ran.recorded(other, "B", "in", "BYE ", "BYE"), 1, "cell {other}");
    }
    assert!(
        ran.stderr.contains("correlated to no cell (released-request), key 5550151: BYE "),
        "{}",
        ran.stderr
    );
}

/// A new request in the first cell's dialog, in its window, is one its call
/// does not expect: it fails that cell and no other; sent once more after
/// the cell ended, it reaches no cell and is logged with its key.
#[test]
fn a_new_request_in_the_window_fails_its_cell_alone_and_after_it_is_logged() {
    let (ran, _) = run_scripted(
        "correlated-new-request",
        serde_json::json!({ "strategy": "to-user" }),
        &numbered(["5550161", "5550162", "5550163"]),
        Pace::AllAtOnce,
        System::DialsTheAddress,
        &mut |line, probe, h| {
            if is_line_of(line, "settled", 0) || is_line_of(line, "cell", 0) {
                let bye = last_sent(h, probe.called, "BYE", "5550161").expect("the system's BYE");
                probe.send(&info_in_dialog_of(&bye, probe.addr()));
            }
            if is_line_of(line, "cell", 0) {
                probe.await_answers(2);
            }
        },
    );

    assert_eq!([ran.exit_of(0), ran.exit_of(1), ran.exit_of(2)], [1, 0, 0], "{}", ran.stderr);
    assert_eq!(ran.recorded(0, "B", "in", "INFO ", "INFO"), 1);
    let verdict = std::fs::read_to_string(ran.bundles[0].join("verdict.json")).expect("a verdict");
    assert!(verdict.contains("INFO"), "{verdict}");
    assert!(
        ran.stderr.contains("correlated to no cell (released-request), key 5550161: INFO "),
        "{}",
        ran.stderr
    );
}

/// Two cells dialling one party hold one key: the first to settle is sent a
/// new request in its window and fails, so its key cools; the second waits,
/// before its run, until the cooling passed, then passes, its run lasting
/// as the first's did: the wait is not charged to it.
#[test]
#[ignore = "slow lane: real clock >= 1 s"]
fn a_cell_held_back_on_a_key_cooling_after_a_failed_cell_runs_once_it_cooled_uncharged() {
    let mut failed: Option<String> = None;
    let (ran, _) = run_scripted(
        "correlated-cooling",
        serde_json::json!({ "strategy": "to-user" }),
        &[Cell::of("alice-calls-bob", None), Cell::of("alice-calls-bob", None)],
        Pace::AllAtOnce,
        System::DialsTheAddress,
        &mut |line, probe, h| {
            if let (None, Some(spec)) = (&failed, spec_of(line, "settled")) {
                failed = Some(spec.to_string());
                let bye = last_sent(h, probe.called, "BYE", "bob").expect("the system's BYE");
                probe.send(&info_in_dialog_of(&bye, probe.addr()));
            }
        },
    );

    let first = usize::from(!failed.as_deref().is_some_and(|s| s.ends_with("cell0.spec.json")));
    let second = 1 - first;
    assert_eq!([ran.exit_of(first), ran.exit_of(second)], [1, 0], "{}", ran.stderr);
    let calls = ran.calls();
    let (first_ran, second_ran) =
        (calls[first].1 - calls[first].0, calls[second].1 - calls[second].0);
    let cooling = i64::try_from(sip_mux::RELEASE_HOLD.as_millis()).expect("ms");
    assert!(
        calls[second].0 >= calls[first].1 + cooling,
        "the second call started at {}, the first settled at {}",
        calls[second].0,
        calls[first].1
    );
    assert!(
        second_ran < first_ran + i64::try_from(WINDOW_MS).expect("ms"),
        "the second cell's run lasted {second_ran} ms, the first's {first_ran} ms: its wait was charged"
    );
}
