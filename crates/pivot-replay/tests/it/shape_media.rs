//! `pivot-replay batch` in shape mode: alice calls bob through a B2BUA on
//! real loopback UDP that anchors the call on a media relay, each endpoint
//! saying 600 ms of synthetic audio where the document's streams state it.
//! What the endpoints recorded (`media.json`) is held to what the relay
//! counted, the call terminated with its BYE. A relay never told the
//! callee's address forwards nothing, and the cell's `media` line fails; the
//! same call on a lane that replays no media leaves no media file and no
//! media line, and a lane that asks for media under the `verbatim` plane is
//! refused.

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use b2bua::anchor::{
    AnchorCommand, AnchorGrant, AnchorPort, AnchorRefused, AnchorSideId, Answer, Open, Probe,
    SessionReport, Unreachable,
};
use b2bua_harness::B2buaSut;
use layer_harness::TransportKind;
use loopback_ports::Kind;
use media_anchor::RelayAnchor;
use media_relay_core::{Notice, RelayConfig};
use scenario_harness::Harness;
use sip_clock::Clock;
use sip_net::{RealSignalingNetwork, SignalingNetwork};
use tokio::sync::mpsc::UnboundedReceiver;

use crate::plain_batch::{answers, fixture, metrics_of, scratch};

/// The relay's ports: a loopback address of their own, no endpoint's.
const RELAY_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 5));
const RELAY_FIRST_PORT: u16 = 31_000;
const CELL: &str = "alice-calls-bob-with-media";

/// [`RelayAnchor`], keeping what the relay answered each release; where
/// `withholds_callee`, the callee side's far address is answered taken and
/// never reaches the relay, as a system that loses the callee's answer.
struct Reporting {
    anchor: RelayAnchor,
    released: Arc<Mutex<Vec<SessionReport>>>,
    withholds_callee: bool,
}

#[async_trait]
impl AnchorPort for Reporting {
    fn pair(&self) -> &str {
        self.anchor.pair()
    }

    async fn open(&self, open: &Open) -> Result<AnchorGrant, AnchorRefused> {
        self.anchor.open(open).await
    }

    async fn send(&self, command: &AnchorCommand) -> Result<Answer, Unreachable> {
        if let AnchorCommand::Far(far) = command {
            if self.withholds_callee && far.side == AnchorSideId::Callee {
                return Ok(Answer::Taken);
            }
        }
        let answer = self.anchor.send(command).await?;
        if let Answer::Released(report) = &answer {
            self.released.lock().unwrap().push(*report);
        }
        Ok(answer)
    }

    async fn list(&self) -> Result<BTreeSet<String>, Unreachable> {
        self.anchor.list().await
    }

    async fn probe(&self) -> Result<Probe, Unreachable> {
        self.anchor.probe().await
    }
}

/// A B2BUA on loopback UDP anchoring every call on a relay of its own
/// through [`Reporting`], the harness it runs in, the relay's release
/// reports and its notices.
struct Anchored {
    h: Harness,
    b2bua: B2buaSut,
    released: Arc<Mutex<Vec<SessionReport>>>,
    _notices: UnboundedReceiver<Notice>,
}

fn stand_anchored(rt: &tokio::runtime::Runtime, withholds_callee: bool) -> Anchored {
    let net: Arc<dyn SignalingNetwork> = Arc::new(RealSignalingNetwork::new());
    let h = Harness::with_network_and_clock(
        "shape-media",
        net.clone(),
        Clock::system(),
        TransportKind::Live,
        Duration::from_secs(5),
    );
    let config = RelayConfig::new(RELAY_IP, RELAY_FIRST_PORT, 8, Duration::from_secs(30))
        .expect("a relay configuration");
    let (relay, notices) = rt.block_on(async { media_relay::spawn(net, config) });
    let released = Arc::new(Mutex::new(Vec::new()));
    let anchor = RelayAnchor::new(relay, RELAY_IP, "shape");
    let port = Reporting { anchor, released: released.clone(), withholds_callee };
    let ingress = loopback_ports::free_addresses(&[Kind::Udp]).expect("a free loopback address")[0];
    let b2bua = rt.block_on(B2buaSut::route_api_call("127.0.0.1", 9).anchor(Arc::new(port)).start(
        &h,
        "b2bua",
        &ingress.to_string(),
    ));
    Anchored { h, b2bua, released, _notices: notices }
}

/// A cell: its case directory, and the fields its hosted lane block states
/// (its `sdp` and `media`).
type Cell = (PathBuf, serde_json::Value);

/// The run-spec of the case at `case` on a hosted lane stating `lane`,
/// alice and bob each on a loopback address of their own.
fn run_spec(
    case: &Path,
    lane: &serde_json::Value,
    ingress: SocketAddr,
    out: &Path,
) -> serde_json::Value {
    let mut block = serde_json::json!({
        "kind": "hosted", "name": "hosted", "ingress": ingress.to_string(), "egress_endpoint": "callee"
    });
    for (key, value) in lane.as_object().expect("the lane's fields") {
        block[key] = value.clone();
    }
    serde_json::json!({
        "case": case,
        "out_dir": out,
        "lane": block,
        "run": {
            "timing_tolerance_ms": 200,
            "endpoint_addresses": { "caller": "127.0.0.2:0", "callee": "127.0.0.3:0" }
        }
    })
}

/// The cell lines of a batch running `cells`, in their order, and each
/// cell's bundle.
fn batch(
    dir: &Path,
    ingress: SocketAddr,
    metrics: SocketAddr,
    cells: &[Cell],
) -> (Vec<serde_json::Value>, Vec<PathBuf>) {
    let spec = dir.join("batch-spec.json");
    let batch =
        serde_json::json!({ "lane": "hosted", "metrics": metrics.to_string(), "work_dir": dir });
    std::fs::write(&spec, batch.to_string()).expect("the batch-spec");
    let mut child = Command::new(env!("CARGO_BIN_EXE_pivot-replay"))
        .arg("batch")
        .arg(&spec)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("the batch process");
    let bundles: Vec<PathBuf> = (0..cells.len()).map(|i| dir.join(format!("cell-{i}"))).collect();
    {
        let mut stdin = child.stdin.take().expect("its stdin");
        for ((case, lane), out) in cells.iter().zip(&bundles) {
            let path = out.with_extension("spec.json");
            std::fs::write(&path, run_spec(case, lane, ingress, out).to_string())
                .expect("a run-spec");
            writeln!(stdin, "{}", path.display()).expect("a cell line");
        }
    }
    let mut cells: Vec<serde_json::Value> =
        BufReader::new(child.stdout.take().expect("its stdout"))
            .lines()
            .map(|line| {
                serde_json::from_str::<serde_json::Value>(&line.expect("a line"))
                    .expect("a JSON line")
            })
            .filter_map(|line| line.get("cell").cloned())
            .collect();
    assert!(child.wait().expect("it exits").success());
    cells.sort_by_key(|cell| cell["spec"].as_str().map(str::to_string));
    (cells, bundles)
}

/// What a batch of `cells` against an anchored B2BUA ([`stand_anchored`])
/// left: each cell line and bundle, and what the relay answered each
/// release.
fn anchored_batch(
    run: &str,
    withholds_callee: bool,
    cells: &[Cell],
) -> (Vec<serde_json::Value>, Vec<PathBuf>, Vec<SessionReport>) {
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("a runtime");
    let anchored = stand_anchored(&rt, withholds_callee);
    let metrics = {
        let metrics = anchored.b2bua.metrics().clone();
        metrics_of(Arc::new(move || metrics.prometheus_text()))
    };
    let dir = scratch(run);
    let (cells, bundles) = rt.block_on(async {
        tokio::task::spawn_blocking({
            let (dir, addr, cells) = (dir.clone(), anchored.b2bua.addr, cells.to_vec());
            move || batch(&dir, addr, metrics, &cells)
        })
        .await
        .expect("the batch ran")
    });
    rt.block_on(b2bua_harness::settle_until(|| anchored.b2bua.is_reaped()));
    anchored.b2bua.assert_fully_reaped();
    let released = anchored.released.lock().unwrap().clone();
    drop(anchored.h);
    (cells, bundles, released)
}

fn media(out: &Path) -> serde_json::Value {
    let text = std::fs::read_to_string(out.join("media.json")).expect("the cell's media.json");
    serde_json::from_str(&text).expect("media.json reads")
}

fn shape_lane() -> serde_json::Value {
    serde_json::json!({ "sdp": "rewrite", "media": "shape" })
}

/// The media cell on a lane in shape mode.
fn shape() -> Cell {
    (fixture(CELL), shape_lane())
}

/// The media cell, alice's stream due 20 ms after her INVITE, long before
/// the system states her an address in its answer: its copy under `run`'s
/// scratch directory.
fn due_at_the_invite(run: &str) -> PathBuf {
    let case = scratch(&format!("{run}-case"));
    std::fs::create_dir_all(case.join("resources")).expect("its resources directory");
    for resource in ["offer.sdp", "answer.sdp"] {
        let at = |dir: &Path| dir.join("resources").join(resource);
        std::fs::copy(at(&fixture(CELL)), at(&case)).expect("a resource");
    }
    let text = std::fs::read_to_string(fixture(CELL).join("scenario.json")).expect("the case");
    let mut document: serde_json::Value = serde_json::from_str(&text).expect("it reads");
    document["media"]["streams"][0]["start"]["step"] = "s1".into();
    let text = serde_json::to_string_pretty(&document).expect("it writes") + "\n";
    std::fs::write(case.join("scenario.json"), text).expect("the early case");
    case
}

#[test]
fn each_endpoint_hears_the_other_through_the_relay_and_its_figures_are_the_relay_s() {
    let (cells, bundles, released) = anchored_batch("shape", false, &[shape()]);
    assert_eq!(cells[0]["exit"], 0, "{cells:?}");
    let lines = answers(&bundles[0]);
    for line in ["call", "media", "media-mode", "media-rules"] {
        assert!(lines.contains(&(line.into(), "pass".into())), "{line}: {lines:?}");
    }
    let media = media(&bundles[0]);
    assert_eq!((&media["mode"], &media["audio"]), (&"shape".into(), &"synthetic".into()));
    let streams = media["figures"]["streams"].as_array().expect("its streams");
    let routes: Vec<(u64, &str, &str)> = streams
        .iter()
        .map(|s| {
            (
                s["stream"].as_u64().unwrap(),
                s["from_leg"].as_str().unwrap(),
                s["to_leg"].as_str().unwrap_or("-"),
            )
        })
        .collect();
    assert_eq!(routes, [(0, "A", "B"), (1, "B", "A")]);
    for s in streams {
        assert_eq!((&s["cut"], &s["lost"]), (&"normal".into(), &"normal".into()), "{s}");
        assert!(s["heard"].as_u64().unwrap() > 0, "{s}");
    }
    let [report] = released.as_slice() else { panic!("one session released: {released:?}") };
    let legs = media["figures"]["legs"].as_array().expect("its legs");
    let sides =
        [report.caller.expect("the caller's side"), report.callee.expect("the callee's side")];
    for (leg, side) in legs.iter().zip(sides) {
        assert_eq!(leg["sent"].as_u64(), Some(side.received.packets), "{leg} {side:?}");
        assert_eq!(leg["heard"].as_u64(), Some(side.sent.packets), "{leg} {side:?}");
        for stated in leg["stated"].as_array().expect("the addresses stated") {
            let stated: SocketAddr = stated.as_str().unwrap().parse().unwrap();
            assert_eq!(stated.ip(), RELAY_IP, "the system states its relay's ports: {leg}");
        }
    }
    for hop in media["hops"].as_array().expect("its hops") {
        assert_eq!(hop["forwarded"], hop["sent"], "{hop}");
    }
}

#[test]
fn a_relay_never_told_the_callee_s_address_cuts_both_streams_and_fails_the_media_line() {
    let (cells, bundles, _) = anchored_batch("withheld", true, &[shape()]);
    assert_eq!(cells[0]["exit"], 1, "{cells:?}");
    let lines = answers(&bundles[0]);
    assert!(lines.contains(&("media".into(), "fail".into())), "{lines:?}");
    assert!(lines.contains(&("call".into(), "pass".into())), "the call itself passes: {lines:?}");
    let text = std::fs::read_to_string(bundles[0].join("verdict.json")).expect("the verdict");
    let verdict: serde_json::Value = serde_json::from_str(&text).expect("it reads");
    let lost: Vec<(u64, bool, bool)> = verdict["failures"]
        .as_array()
        .expect("its failures")
        .iter()
        .filter(|f| f["failure"] == "media-lost")
        .map(|f| {
            (
                f["stream"].as_u64().unwrap(),
                f["at_start"] == true,
                f["lost_ms"].as_u64().unwrap() > 500,
            )
        })
        .collect();
    assert_eq!(lost, [(0, true, true), (1, true, true)], "{verdict:#}");
}

#[test]
fn a_stream_due_before_the_system_stated_an_address_waits_for_it_and_is_heard_whole() {
    let (cells, bundles, _) =
        anchored_batch("early", false, &[(due_at_the_invite("early"), shape_lane())]);
    assert_eq!(cells[0]["exit"], 0, "{cells:?}");
    let media = media(&bundles[0]);
    let alice = &media["figures"]["streams"][0];
    assert!(alice["waited_ms"].as_u64().unwrap() > 0, "{alice}");
    assert_eq!(
        (&alice["cut_ms"], &alice["lost_ms"], &alice["heard"]),
        (&0.into(), &0.into(), &30.into()),
        "{alice}"
    );
}

#[test]
fn a_lane_that_replays_no_media_leaves_no_media_file_and_one_that_cannot_is_refused() {
    let lanes = [
        (fixture(CELL), serde_json::json!({ "sdp": "rewrite" })),
        (fixture(CELL), serde_json::json!({ "media": "shape" })),
    ];
    let (cells, bundles, _) = anchored_batch("no-media", false, &lanes);
    assert_eq!(cells[0]["exit"], 0, "{cells:?}");
    assert!(!bundles[0].join("media.json").exists());
    assert!(answers(&bundles[0]).iter().all(|(name, _)| !name.starts_with("media")));
    assert_eq!(cells[1]["exit"], 2, "{cells:?}");
}
