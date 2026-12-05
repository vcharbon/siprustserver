//! `pivot-replay batch` on a hosted lane whose system the rig does not
//! manage: a B2BUA the test stands on real loopback UDP, routing every call
//! by its own configuration to Bob's address fixed before the run, which the
//! rig neither starts nor reads. The batch-spec states no `metrics`, and the
//! lane block states the system routes itself. Alice's call with media
//! passes on what the endpoints saw and heard: no dial carries `X-Api-Call`,
//! the batch's end states no gate and waits for none, and the cell has no
//! `cleanup` line. The same block stating nothing of routing pins the dial.

use std::io::{BufRead, BufReader, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use b2bua_harness::{B2buaSut, HomeRoutes};
use layer_harness::TransportKind;
use loopback_ports::Kind;
use pivot_replay::plain_hosted::DESTINATION_HEADER;
use scenario_harness::Harness;
use sip_clock::Clock;
use sip_net::{RealSignalingNetwork, SignalingNetwork};
use sip_net_testkit::RecordedSipEntry;

use crate::plain_batch::{answers, fixture, scratch};

const CELL: &str = "alice-calls-bob-with-media";

/// What a batch of the media cell left: its protocol lines, its bundle, the
/// system's ingress and the datagrams the system's socket took and sent.
struct Ran {
    lines: Vec<serde_json::Value>,
    out: PathBuf,
    ingress: SocketAddr,
    wire: Vec<RecordedSipEntry>,
}

/// The media cell run as a batch of one against a B2BUA routing every call
/// to Bob's fixed address, the lane block stating `routes_itself` where set.
fn run(run: &str, routes_itself: bool) -> Ran {
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("a runtime");
    let net: Arc<dyn SignalingNetwork> = Arc::new(RealSignalingNetwork::new());
    let h = Harness::with_network_and_clock(
        run,
        net,
        Clock::system(),
        TransportKind::Live,
        Duration::from_secs(5),
    );
    let free =
        loopback_ports::free_addresses(&[Kind::Udp, Kind::Udp]).expect("free loopback addresses");
    let (ingress, bob) = (free[0], free[1]);
    let routes = HomeRoutes::new("front").route("front", bob, "front");
    let b2bua =
        rt.block_on(B2buaSut::route_by_home(routes).start(&h, "b2bua", &ingress.to_string()));
    let dir = scratch(run);
    let out = dir.join("cell");
    let lines = rt.block_on(async {
        tokio::task::spawn_blocking({
            let (dir, out) = (dir.clone(), out.clone());
            move || batch(&dir, &out, ingress, bob, routes_itself)
        })
        .await
        .expect("the batch ran")
    });
    rt.block_on(b2bua_harness::settle_until(|| b2bua.is_reaped()));
    b2bua.assert_fully_reaped();
    drop(b2bua);
    let wire = rt.block_on(h.finish()).entries();
    Ran { lines, out, ingress, wire }
}

/// The batch's protocol lines once it ran the media cell into `out` on the
/// lane at `ingress`, Bob bound at `bob`; the batch-spec states no `metrics`.
fn batch(
    dir: &Path,
    out: &Path,
    ingress: SocketAddr,
    bob: SocketAddr,
    routes_itself: bool,
) -> Vec<serde_json::Value> {
    let spec = dir.join("batch-spec.json");
    std::fs::write(&spec, serde_json::json!({ "lane": "standing", "work_dir": dir }).to_string())
        .expect("the batch-spec");
    let mut block = serde_json::json!({
        "kind": "hosted", "name": "standing", "ingress": ingress.to_string(),
        "egress_endpoint": "callee", "sdp": "rewrite", "media": "shape"
    });
    if routes_itself {
        block["routes_itself"] = true.into();
    }
    let cell = out.with_extension("spec.json");
    let run_spec = serde_json::json!({
        "case": fixture(CELL),
        "out_dir": out,
        "lane": block,
        "run": {
            "timing_tolerance_ms": 200,
            "endpoint_addresses": { "caller": "127.0.0.2:0", "callee": bob.to_string() }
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

/// The INVITEs the system took at `ingress`, as their bytes read.
fn invites_to(wire: &[RecordedSipEntry], ingress: SocketAddr) -> Vec<String> {
    wire.iter()
        .filter(|entry| entry.to == ingress)
        .filter(|entry| sip_message::sniff::req_method(&entry.raw).as_deref() == Some("INVITE"))
        .map(|entry| String::from_utf8_lossy(&entry.raw).into_owned())
        .collect()
}

#[test]
fn a_call_through_a_system_routing_itself_passes_on_what_the_endpoints_saw_and_heard() {
    let ran = run("own-routing", true);

    let cell = ran.lines.iter().find_map(|l| l.get("cell")).expect("a cell line");
    assert_eq!(cell["exit"], 0, "{:?}", ran.lines);
    let invites = invites_to(&ran.wire, ran.ingress);
    assert!(!invites.is_empty(), "the system took Alice's INVITE: {:?}", ran.wire.len());
    for invite in &invites {
        assert!(!invite.contains(DESTINATION_HEADER), "no dial is pinned: {invite}");
    }
    let lines = answers(&ran.out);
    for line in ["call", "media"] {
        assert!(lines.contains(&(line.into(), "pass".into())), "{line}: {lines:?}");
    }
    assert!(lines.iter().all(|(name, _)| name != "cleanup"), "no cleanup line: {lines:?}");
    let end = &ran.lines.last().expect("the end line")["end"];
    assert_eq!(end["gates"], serde_json::json!([]), "{end}");
    assert_eq!(end["dirty"], serde_json::Value::Null, "{end}");
}

#[test]
fn a_block_stating_nothing_of_routing_pins_every_dial() {
    let ran = run("pinned-routing", false);

    let invites = invites_to(&ran.wire, ran.ingress);
    assert!(!invites.is_empty(), "the system took Alice's INVITE");
    for invite in &invites {
        assert!(invite.contains(DESTINATION_HEADER), "the dial is pinned: {invite}");
    }
}
