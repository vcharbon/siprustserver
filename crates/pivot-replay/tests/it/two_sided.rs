//! `pivot-replay batch` on a hosted lane whose system takes SIP from each side
//! at an address of its own (the lane block's `called_side`): a B2BUA on real
//! loopback UDP serving a home at the lane's ingress, where Alice dials, and
//! a home at the called side, where it dials Bob from. The cell passes; the
//! same cell against a B2BUA that dials Bob from its ingress home fails at
//! the per-side source check, though every message of the call arrives.

use std::io::{BufRead, BufReader, Write};
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use b2bua_harness::{B2buaSut, HomeRoutes};
use layer_harness::TransportKind;
use loopback_ports::Kind;
use scenario_harness::Harness;
use sip_clock::Clock;
use sip_net::{RealSignalingNetwork, SignalingNetwork};

use crate::plain_batch::{answers, fixture, scratch};

/// The B2BUA's two homes and Bob's fixed address, each free on loopback.
struct Addresses {
    front: SocketAddr,
    back: SocketAddr,
    bob: SocketAddr,
}

/// The `alice-calls-bob` cell run as a hosted batch of one against a B2BUA
/// serving `front` and, where `dials_from_back`, `back`, dialling Bob from
/// `back` where it serves it and from `front` otherwise; the lane block
/// states `back` as its called side. The batch's protocol lines and the
/// cell's bundle.
fn run(
    run: &str,
    dials_from_back: bool,
) -> (Vec<serde_json::Value>, std::path::PathBuf, Addresses) {
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("a runtime");
    let net: Arc<dyn SignalingNetwork> = Arc::new(RealSignalingNetwork::new());
    let h = Harness::with_network_and_clock(
        run,
        net,
        Clock::system(),
        TransportKind::Live,
        Duration::from_secs(5),
    );
    let free = loopback_ports::free_addresses(&[Kind::Udp, Kind::Udp, Kind::Udp])
        .expect("free loopback addresses");
    let at = Addresses { front: free[0], back: free[1], bob: free[2] };
    let home = if dials_from_back { "back" } else { "front" };
    let routes = HomeRoutes::new("front").route("front", at.bob, home);
    let builder = B2buaSut::route_by_home(routes);
    let builder =
        if dials_from_back { builder.with_home("back", &at.back.to_string()) } else { builder };
    let _b2bua = rt.block_on(builder.start(&h, "b2bua", &at.front.to_string()));
    let dir = scratch(run);
    let out = dir.join("cell");
    let lines = rt.block_on(async {
        tokio::task::spawn_blocking({
            let (dir, out) = (dir.clone(), out.clone());
            let (front, back, bob) = (at.front, at.back, at.bob);
            move || batch(&dir, &out, front, back, bob)
        })
        .await
        .expect("the batch ran")
    });
    drop(h);
    (lines, out, at)
}

/// The batch's protocol lines once it ran the cell into `out` on the lane
/// at `front` whose called side is `back`, Bob bound at `bob`.
fn batch(
    dir: &Path,
    out: &Path,
    front: SocketAddr,
    back: SocketAddr,
    bob: SocketAddr,
) -> Vec<serde_json::Value> {
    let spec = dir.join("batch-spec.json");
    std::fs::write(&spec, serde_json::json!({ "lane": "two-sided", "work_dir": dir }).to_string())
        .expect("the batch-spec");
    let cell = out.with_extension("spec.json");
    let run_spec = serde_json::json!({
        "case": fixture("alice-calls-bob"),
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

#[test]
fn a_call_through_a_system_dialling_from_its_called_side_passes() {
    let (lines, out, _) = run("two-sided-homes", true);

    let cell = lines.iter().find_map(|l| l.get("cell")).expect("a cell line");
    assert_eq!(cell["exit"], 0, "{lines:?}");
    assert_eq!(failures(&out), Vec::<serde_json::Value>::new());
    assert!(answers(&out).contains(&("call".into(), "pass".into())), "{:?}", answers(&out));
}

#[test]
fn a_call_through_a_system_dialling_from_its_ingress_fails_at_the_called_side() {
    let (_, out, at) = run("two-sided-one-home", false);

    let failures = failures(&out);
    assert_eq!(failures.len(), 1, "{failures:#?}");
    assert_eq!(failures[0]["site"], "per-side source", "{failures:#?}");
    assert_eq!(failures[0]["expected"], at.back.to_string(), "{failures:#?}");
    let front = at.front;
    assert_eq!(
        failures[0]["observed"],
        format!(
            "INVITE to callee from {front}; ACK to callee from {front}; BYE to callee from {front}"
        ),
        "{failures:#?}"
    );
    assert!(answers(&out).contains(&("call".into(), "fail".into())), "{:?}", answers(&out));
}
