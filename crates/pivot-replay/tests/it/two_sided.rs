//! `pivot-replay batch` on a hosted lane whose system takes SIP from each side
//! at an address of its own (the lane block's `called_side`): a B2BUA on real
//! loopback UDP serving a home at the lane's ingress, where Alice dials, and
//! a home at the called side, where it dials Bob from. The cell passes, and
//! Bob's own BYE reaches the called side; the same cell against a B2BUA that
//! dials Bob from its ingress home fails at the per-side source check, though
//! every message of the call arrives. A case dialling an endpoint that also
//! places a call is refused before anything is bound.

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use b2bua_harness::{B2buaSut, HomeRoutes};
use layer_harness::TransportKind;
use loopback_ports::Kind;
use scenario_harness::Harness;
use sip_clock::Clock;
use sip_net::{RealSignalingNetwork, SignalingNetwork};
use sip_net_testkit::RecordedSipEntry;

use crate::plain_batch::{answers, fixture, scratch};

/// The B2BUA's two homes and Bob's fixed address, each free on loopback.
struct Addresses {
    front: SocketAddr,
    back: SocketAddr,
    bob: SocketAddr,
}

fn free() -> Addresses {
    let free = loopback_ports::free_addresses(&[Kind::Udp, Kind::Udp, Kind::Udp])
        .expect("free loopback addresses");
    Addresses { front: free[0], back: free[1], bob: free[2] }
}

/// What a batch of one cell left: its protocol lines, its bundle, the
/// addresses it ran on and the datagrams the B2BUA's sockets took.
struct Ran {
    lines: Vec<serde_json::Value>,
    out: PathBuf,
    at: Addresses,
    wire: Vec<RecordedSipEntry>,
}

/// The cell `case` run as a hosted batch of one against a B2BUA serving
/// `front` and, where `dials_from_back`, `back`, dialling Bob from `back`
/// where it serves it and from `front` otherwise; the lane block states
/// `back` as its called side.
fn run(run: &str, case: &Path, dials_from_back: bool) -> Ran {
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("a runtime");
    let net: Arc<dyn SignalingNetwork> = Arc::new(RealSignalingNetwork::new());
    let h = Harness::with_network_and_clock(
        run,
        net,
        Clock::system(),
        TransportKind::Live,
        Duration::from_secs(5),
    );
    let at = free();
    let home = if dials_from_back { "back" } else { "front" };
    let routes = HomeRoutes::new("front").route("front", at.bob, home);
    let builder = B2buaSut::route_by_home(routes);
    let builder =
        if dials_from_back { builder.with_home("back", &at.back.to_string()) } else { builder };
    let b2bua = rt.block_on(builder.start(&h, "b2bua", &at.front.to_string()));
    let dir = scratch(run);
    let out = dir.join("cell");
    let lines = rt.block_on(async {
        tokio::task::spawn_blocking({
            let (dir, out, case) = (dir.clone(), out.clone(), case.to_path_buf());
            let (front, back, bob) = (at.front, at.back, at.bob);
            move || batch(&dir, &case, &out, (front, back), bob)
        })
        .await
        .expect("the batch ran")
    });
    drop(b2bua);
    let wire = rt.block_on(h.finish()).entries();
    Ran { lines, out, at, wire }
}

/// The batch's protocol lines once it ran `case` into `out` on the lane at
/// `front` whose called side is `back`, Bob bound at `bob`.
fn batch(
    dir: &Path,
    case: &Path,
    out: &Path,
    (front, back): (SocketAddr, SocketAddr),
    bob: SocketAddr,
) -> Vec<serde_json::Value> {
    let spec = dir.join("batch-spec.json");
    std::fs::write(&spec, serde_json::json!({ "lane": "two-sided" }).to_string())
        .expect("the batch-spec");
    let cell = out.with_extension("spec.json");
    let run_spec = serde_json::json!({
        "case": case,
        "out_dir": out,
        "lane": { "kind": "hosted", "name": "two-sided", "ingress": front.to_string(),
                  "called_side": back.to_string(), "egress_endpoint": "callee" },
        "run": {
            "timing_tolerance_ms": 200,
            "endpoint_addresses": { "caller": "127.0.0.1:0", "callee": bob.to_string() }
        }
    });
    std::fs::write(&cell, run_spec.to_string()).expect("the run-spec");
    let mut child = Command::new(env!("CARGO_BIN_EXE_pivot-replay"))
        .arg("batch")
        .arg(&spec)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("the batch process");
    writeln!(child.stdin.take().expect("its stdin"), "{}", cell.display()).expect("a cell line");
    let lines = BufReader::new(child.stdout.take().expect("its stdout"))
        .lines()
        .map(|line| serde_json::from_str(&line.expect("a line")).expect("a JSON line"))
        .collect();
    assert!(child.wait().expect("it exits").success());
    lines
}

/// The failures of the verdict in the bundle at `out`.
fn failures(out: &Path) -> Vec<serde_json::Value> {
    let text = std::fs::read_to_string(out.join("verdict.json")).expect("the cell's verdict");
    let verdict: serde_json::Value = serde_json::from_str(&text).expect("a verdict");
    verdict["failures"].as_array().cloned().unwrap_or_default()
}

/// `alice-calls-bob` rewritten under `dir` with `edit` applied to its
/// document, its resources beside it.
fn variant(dir: &Path, edit: impl FnOnce(&mut serde_json::Value)) -> PathBuf {
    let source = fixture("alice-calls-bob");
    let case = dir.join("case");
    std::fs::create_dir_all(case.join("resources")).expect("the case directory");
    for file in ["offer.sdp", "answer.sdp"] {
        std::fs::copy(source.join("resources").join(file), case.join("resources").join(file))
            .expect("a resource");
    }
    let text = std::fs::read_to_string(source.join("scenario.json")).expect("the scenario");
    let mut document: serde_json::Value = serde_json::from_str(&text).expect("a document");
    edit(&mut document);
    std::fs::write(case.join("scenario.json"), document.to_string()).expect("the variant");
    case
}

/// The call of `alice-calls-bob`, Bob hanging up: `s10` to `s13` are his BYE
/// and its 200.
fn bob_hangs_up(document: &mut serde_json::Value) {
    let flow = document["flow"].as_array_mut().expect("a flow");
    let step = |id: &str, leg: &str, op: &str, msg: serde_json::Value, from: &str| {
        let mut step = serde_json::json!({ "id": id, "leg": leg, "op": op, "in_dialog": true, "msg": msg,
            "delay": { "compressible": true, "from": from, "ms": 0, "timer_linked": false } });
        if op == "expect" {
            step["check"] = "assert".into();
        }
        step
    };
    let ok = serde_json::json!({ "cseq-method": "BYE", "reason": "OK", "status": 200 });
    flow[9] = step("s10", "B", "send", serde_json::json!({ "method": "BYE" }), "step:s9");
    flow[10] = step("s11", "A", "expect", serde_json::json!({ "method": "BYE" }), "step:s10");
    flow[11] = step("s12", "A", "send", ok.clone(), "step:s11");
    flow[12] = step("s13", "B", "expect", ok, "step:s12");
}

/// The requests of `wire` sent from `from`: each one's method and where it went.
fn requests_from(wire: &[RecordedSipEntry], from: SocketAddr) -> Vec<(String, SocketAddr)> {
    wire.iter()
        .filter(|entry| entry.from == from)
        .filter_map(|entry| {
            let method = sip_message::sniff::req_method(&entry.raw)?;
            Some((method.to_string(), entry.to))
        })
        .collect()
}

#[test]
fn a_call_through_a_system_dialling_from_its_called_side_passes() {
    let case = fixture("alice-calls-bob");
    let ran = run("two-sided-homes", &case, true);

    let cell = ran.lines.iter().find_map(|l| l.get("cell")).expect("a cell line");
    assert_eq!(cell["exit"], 0, "{:?}", ran.lines);
    assert_eq!(failures(&ran.out), Vec::<serde_json::Value>::new());
    assert!(answers(&ran.out).contains(&("call".into(), "pass".into())), "{:?}", answers(&ran.out));
}

#[test]
fn the_called_partys_own_bye_reaches_the_called_side() {
    let dir = scratch("two-sided-bob-hangs-up-case");
    let case = variant(&dir, bob_hangs_up);
    let ran = run("two-sided-bob-hangs-up", &case, true);

    let byes: Vec<SocketAddr> = requests_from(&ran.wire, ran.at.bob)
        .into_iter()
        .filter(|(method, _)| method == "BYE")
        .map(|(_, to)| to)
        .collect();
    assert!(
        !byes.is_empty(),
        "Bob's BYE is on the wire: {:?}",
        requests_from(&ran.wire, ran.at.bob)
    );
    assert!(byes.iter().all(|to| *to == ran.at.back), "{byes:?} reach {}", ran.at.back);
    assert_eq!(failures(&ran.out), Vec::<serde_json::Value>::new());
}

#[test]
fn a_call_through_a_system_dialling_from_its_ingress_fails_at_the_called_side() {
    let case = fixture("alice-calls-bob");
    let ran = run("two-sided-one-home", &case, false);

    let failures = failures(&ran.out);
    assert_eq!(failures.len(), 1, "{failures:#?}");
    assert_eq!(failures[0]["site"], "per-side source", "{failures:#?}");
    assert_eq!(failures[0]["expected"], ran.at.back.to_string(), "{failures:#?}");
    let observed = failures[0]["observed"].as_str().expect("the observed requests");
    let seen: Vec<(&str, &str)> = observed
        .split("; ")
        .map(|each| {
            let (request, source) = each.split_once(" from ").expect("a request and its source");
            (request.split(' ').next().expect("its method"), source)
        })
        .collect();
    let front = ran.at.front.to_string();
    assert!(seen.iter().all(|(_, source)| *source == front), "{seen:?}");
    let methods: BTreeSet<&str> = seen.iter().map(|(method, _)| *method).collect();
    assert_eq!(methods, BTreeSet::from(["INVITE", "ACK", "BYE"]), "{seen:?}");
    assert!(answers(&ran.out).contains(&("call".into(), "fail".into())), "{:?}", answers(&ran.out));
}

#[test]
fn a_case_dialling_an_endpoint_that_also_places_a_call_is_refused_before_any_bind() {
    let dir = scratch("two-sided-dialled-caller");
    let case = variant(&dir, |document| {
        document["calls"].as_array_mut().expect("calls").push(serde_json::json!({
            "attempts": [{ "branch": 0, "callee": { "identity": "caller" }, "leg": "A", "position": 0 }],
            "caller_leg": "B", "id": "c2"
        }));
    });
    let at = free();
    let out = dir.join("cell");
    let lines = batch(&dir, &case, &out, (at.front, at.back), at.bob);

    let cell = lines.iter().find_map(|l| l.get("cell")).expect("a cell line");
    assert_eq!(cell["exit"], 2, "{lines:?}");
    assert!(
        cell.to_string().contains("the case dials callee, caller, which also place(s) a call"),
        "{lines:?}"
    );
    assert!(!out.exists(), "a refused cell leaves no bundle");
}
