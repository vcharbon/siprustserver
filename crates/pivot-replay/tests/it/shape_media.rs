//! `pivot-replay batch` in shape mode: alice calls bob through a B2BUA on
//! real loopback UDP that anchors the call on a media relay, each endpoint
//! saying 600 ms of synthetic audio where the document's streams state it.
//! What the endpoints recorded (`media.json`) is held to what the relay
//! counted, the call terminated with its BYE. A relay never told the
//! callee's address forwards nothing, and the cell's `media` line fails; the
//! same call on a lane that replays no media leaves no media file and no
//! media line, and a lane that asks for media under the `verbatim` plane is
//! refused. A lane that keeps audio leaves one WAV per stream of G.711, the
//! stream's whole length, the voice where it was heard and silence where
//! the relay dropped it; none of opaque frames; a lane that keeps none
//! leaves none and says nothing of it. A telephone event each way is sent
//! and heard whole, its digit the one its script played. Two cells at once
//! on one fixed called address each hear audio both ways on RTP ports of
//! their own.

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
use media_relay::RelayNotice;
use media_relay_core::RelayConfig;
use scenario_harness::Harness;
use sip_clock::Clock;
use sip_net::{RealSignalingNetwork, SignalingNetwork};
use tokio::sync::mpsc::Receiver;

use crate::plain_batch::{answers, fixture, metrics_of, scratch};

/// The relay's ports: a loopback address of their own, no endpoint's.
const RELAY_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 5));
const RELAY_FIRST_PORT: u16 = 31_000;

/// The pairs each test's relay holds: the relay of the `n`-th run of
/// [`RUNS`] from `RELAY_FIRST_PORT + 2 * RELAY_PAIRS * n`, so that tests run
/// at once bind none of another's.
const RELAY_PAIRS: u16 = 8;

/// The runs of this file's tests.
const RUNS: [&str; 9] =
    ["shape", "withheld", "early", "g729", "no-media", "events", "shared", "two-lines", "secured"];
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
            self.released.lock().unwrap().push(report.clone());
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
    _notices: Receiver<RelayNotice>,
}

fn stand_anchored(rt: &tokio::runtime::Runtime, withholds_callee: bool, nth: u16) -> Anchored {
    let net: Arc<dyn SignalingNetwork> = Arc::new(RealSignalingNetwork::new());
    let h = Harness::with_network_and_clock(
        "shape-media",
        net.clone(),
        Clock::system(),
        TransportKind::Live,
        Duration::from_secs(5),
    );
    let first_port = RELAY_FIRST_PORT + 2 * RELAY_PAIRS * nth;
    let config = RelayConfig::new(RELAY_IP, first_port, RELAY_PAIRS, Duration::from_secs(30))
        .expect("a relay configuration");
    let (relay, notices) = rt.block_on(async { media_relay::spawn(net, config) });
    let released = Arc::new(Mutex::new(Vec::new()));
    let anchor = RelayAnchor::new(relay, "shape");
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
pub(crate) type Cell = (PathBuf, serde_json::Value);

/// The cells of a batch sharing one fixed called address, told apart there
/// by the header each dial carries (`crate::lanes::multiplexed`).
const SHARED_HEADER: &str = "X-Cell-Token";

/// The run-spec of the case at `case` on a hosted lane stating `lane`,
/// alice and bob each on a loopback address of their own, bob's the fixed
/// `shared` one where stated.
fn run_spec(
    case: &Path,
    lane: &serde_json::Value,
    ingress: SocketAddr,
    out: &Path,
    shared: Option<SocketAddr>,
) -> serde_json::Value {
    let callee = shared.map_or_else(|| "127.0.0.3:0".to_string(), |at| at.to_string());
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
            "endpoint_addresses": { "caller": "127.0.0.2:0", "callee": callee }
        }
    })
}

/// The cell lines of a batch running `cells`, in their order, and each
/// cell's bundle; every cell at once on the fixed called address `shared`
/// where stated.
pub(crate) fn batch(
    dir: &Path,
    ingress: SocketAddr,
    metrics: SocketAddr,
    cells: &[Cell],
    shared: Option<SocketAddr>,
) -> (Vec<serde_json::Value>, Vec<PathBuf>) {
    let spec = dir.join("batch-spec.json");
    let mut batch =
        serde_json::json!({ "lane": "hosted", "metrics": metrics.to_string(), "work_dir": dir });
    if let Some(called) = shared {
        batch["correlation"] = serde_json::json!({
            "strategy": "header", "name": SHARED_HEADER,
            "addresses": [called.to_string()], "window_ms": 300
        });
    }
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
            std::fs::write(&path, run_spec(case, lane, ingress, out, shared).to_string())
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
pub(crate) fn anchored_batch(
    run: &str,
    withholds_callee: bool,
    cells: &[Cell],
) -> (Vec<serde_json::Value>, Vec<PathBuf>, Vec<SessionReport>) {
    anchored_batch_sharing(run, withholds_callee, cells, None)
}

/// [`anchored_batch`], its cells at once on the fixed called address
/// `shared` where stated.
fn anchored_batch_sharing(
    run: &str,
    withholds_callee: bool,
    cells: &[Cell],
    shared: Option<SocketAddr>,
) -> (Vec<serde_json::Value>, Vec<PathBuf>, Vec<SessionReport>) {
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("a runtime");
    let nth = RUNS.iter().position(|named| *named == run).expect("a run RUNS names");
    let anchored = stand_anchored(&rt, withholds_callee, u16::try_from(nth).expect("a few runs"));
    let metrics = {
        let metrics = anchored.b2bua.metrics().clone();
        metrics_of(Arc::new(move || metrics.prometheus_text()))
    };
    let dir = scratch(run);
    let (cells, bundles) = rt.block_on(async {
        tokio::task::spawn_blocking({
            let (dir, addr, cells) = (dir.clone(), anchored.b2bua.addr, cells.to_vec());
            move || batch(&dir, addr, metrics, &cells, shared)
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

pub(crate) fn media(out: &Path) -> serde_json::Value {
    let text = std::fs::read_to_string(out.join("media.json")).expect("the cell's media.json");
    serde_json::from_str(&text).expect("media.json reads")
}

fn shape_lane() -> serde_json::Value {
    serde_json::json!({ "sdp": "rewrite", "media": "shape" })
}

/// A lane in shape mode that keeps every cell's audio.
fn keeping_lane() -> serde_json::Value {
    serde_json::json!({ "sdp": "rewrite", "media": "shape", "keep_audio": "all" })
}

/// The media cell on a lane in shape mode that keeps its audio.
fn shape() -> Cell {
    (fixture(CELL), keeping_lane())
}

/// The samples of the WAV file `stream` names in the bundle at `out`.
fn kept(out: &Path, stream: &serde_json::Value) -> Vec<i16> {
    samples_of(out, &stream["audio"])
}

/// The samples of the WAV file `audio` names in the bundle at `out`.
fn samples_of(out: &Path, audio: &serde_json::Value) -> Vec<i16> {
    let file = audio["file"].as_str().unwrap_or_else(|| panic!("a file: {audio}"));
    let bytes = std::fs::read(out.join(file)).expect("the file it names");
    assert_eq!(&bytes[..4], b"RIFF", "{file}");
    bytes[44..].chunks(2).map(|pair| i16::from_le_bytes([pair[0], pair[1]])).collect()
}

/// Each 20 ms of `samples`: `.` where every sample is silent, `v` else.
fn frames(samples: &[i16]) -> String {
    samples.chunks(160).map(|f| if f.iter().all(|s| *s == 0) { '.' } else { 'v' }).collect()
}

/// That the bundle at `out` keeps no audio and its `media.json` says none.
fn keeps_none(out: &Path) {
    assert!(!out.join("media").exists(), "no kept audio under {}", out.display());
    let media = media(out);
    assert!(media.get("audio_kept").is_none(), "{media}");
    for stream in media["figures"]["streams"].as_array().expect("its streams") {
        assert!(stream.get("audio").is_none(), "{stream}");
    }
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
    let sides = [
        report.caller.clone().expect("the caller's side"),
        report.callee.clone().expect("the callee's side"),
    ];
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
    let listeners = media["audio_kept"]["listeners"].clone();
    assert_eq!(
        media["audio_kept"],
        serde_json::json!({
            "level": "all",
            "max_bytes": 8 << 20,
            "dropped_streams": 0,
            "listeners": listeners
        })
    );
    let of_legs = listeners.as_array().expect("one a leg");
    assert_eq!(of_legs.len(), 2, "{listeners}");
    for (leg, listener) in ["A", "B"].into_iter().zip(of_legs) {
        let audio = &listener["audio"];
        assert_eq!((&listener["leg"], listener.get("lacks")), (&leg.into(), None), "{listeners}");
        assert_eq!(audio["file"], format!("media/heard-by-{leg}.wav"), "{listeners}");
        let samples = samples_of(&bundles[0], audio);
        assert_eq!(audio["samples"].as_u64(), Some(samples.len() as u64), "{listeners}");
        let heard = frames(&samples);
        let voiced = heard.trim_matches('.');
        assert!(
            !voiced.contains('.') && [30, 31].contains(&voiced.len()),
            "its 30 packets: {heard}"
        );
        assert!(heard.starts_with('.') && heard.ends_with('.'), "silent around them: {heard}");
    }
    for s in streams {
        let samples = kept(&bundles[0], s);
        assert_eq!(s["audio"]["samples"].as_u64(), Some(30 * 160), "its 30 packets: {s}");
        assert_eq!((samples.len(), &s["audio"]["rate"]), (30 * 160, &8000.into()), "{s}");
        assert_eq!(s["audio"]["starts_after_due_ms"], s["first_sent_ms"], "{s}");
        let heard = frames(&samples);
        assert_eq!(heard.matches('v').count(), 30, "every packet heard is the voice: {heard}");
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
    let media = media(&bundles[0]);
    for s in media["figures"]["streams"].as_array().expect("its streams") {
        let samples = kept(&bundles[0], s);
        assert_eq!(samples.len(), 30 * 160, "the stream's whole length: {s}");
        assert_eq!(frames(&samples), ".".repeat(30), "what the relay dropped is silent: {s}");
    }
}

/// Her first packet alone may be cut: the system tells its relay of bob
/// without awaiting it, so on a loaded box the packet can overtake that.
#[test]
fn a_stream_due_before_the_system_stated_an_address_waits_for_it_and_is_heard_whole() {
    let (cells, bundles, _) =
        anchored_batch("early", false, &[(due_at_the_invite("early"), shape_lane())]);
    assert_eq!(cells[0]["exit"], 0, "{cells:?}");
    let media = media(&bundles[0]);
    let alice = &media["figures"]["streams"][0];
    assert!(alice["waited_ms"].as_u64().unwrap() > 0, "{alice}");
    assert_eq!((&alice["sent"], &alice["lost_ms"]), (&30.into(), &0.into()), "{alice}");
    let start = (alice["cut_ms"].as_u64().unwrap(), alice["heard"].as_u64().unwrap());
    assert!([(0, 30), (20, 29)].contains(&start), "{alice}");
    keeps_none(&bundles[0]);
}

/// The media cell with both parties on G.729 (payload type 18, RFC 3551
/// §4.5.6) without Annex B (RFC 4856 §2.1.9): its offer, its answer and
/// each stream; its copy under `run`'s scratch directory.
fn on_g729(run: &str) -> PathBuf {
    let case = scratch(&format!("{run}-case"));
    std::fs::create_dir_all(case.join("resources")).expect("its resources directory");
    for resource in ["offer.sdp", "answer.sdp"] {
        let at = |dir: &Path| dir.join("resources").join(resource);
        let sdp = std::fs::read_to_string(at(&fixture(CELL))).expect("a resource");
        let sdp = sdp
            .replace("RTP/AVP 0", "RTP/AVP 18")
            .replace("a=rtpmap:0 PCMU/8000", "a=rtpmap:18 G729/8000\r\na=fmtp:18 annexb=no");
        std::fs::write(at(&case), sdp).expect("a G.729 resource");
    }
    let text = std::fs::read_to_string(fixture(CELL).join("scenario.json")).expect("the case");
    let mut document: serde_json::Value = serde_json::from_str(&text).expect("it reads");
    for stream in document["media"]["streams"].as_array_mut().expect("its streams") {
        stream["payload_types"][0]["pt"] = 18.into();
    }
    let text = serde_json::to_string_pretty(&document).expect("it writes") + "\n";
    std::fs::write(case.join("scenario.json"), text).expect("the G.729 case");
    case
}

#[test]
fn a_g729_stream_crosses_the_relay_as_opaque_frames_of_its_size_and_timing() {
    let (cells, bundles, released) =
        anchored_batch("g729", false, &[(on_g729("g729"), keeping_lane())]);
    assert_eq!(cells[0]["exit"], 0, "{cells:?}");
    let media = media(&bundles[0]);
    let streams = media["figures"]["streams"].as_array().expect("its streams");
    let figures: Vec<(bool, u64, u64, u64)> = streams
        .iter()
        .map(|s| {
            let n = |field: &str| s[field].as_u64().unwrap();
            (s["opaque"] == true, n("sent"), n("heard"), n("cut_ms"))
        })
        .collect();
    assert_eq!(figures, [(true, 30, 30, 0), (true, 30, 30, 0)], "{media:#}");
    let [report] = released.as_slice() else { panic!("one session released: {released:?}") };
    for side in [
        report.caller.as_ref().expect("the caller's side"),
        report.callee.as_ref().expect("the callee's"),
    ] {
        assert_eq!((side.sent.packets, side.sent.bytes), (30, 30 * (12 + 20)), "{side:?}");
    }
    let text = std::fs::read_to_string(bundles[0].join("verifications.json")).expect("its lines");
    let lines: Vec<serde_json::Value> = serde_json::from_str(&text).expect("a list of lines");
    let mode = lines.iter().find(|l| l["name"] == "media-mode").expect("a media-mode line");
    let said = mode["message"].as_str().expect("its message");
    assert!(said.contains("; 2 stream(s) of G.729 carry opaque frames"), "{said}");
    assert!(!bundles[0].join("media").exists(), "opaque frames are never kept");
    assert_eq!(media["audio_kept"]["dropped_streams"], 0, "{media:#}");
    let why = "30 packet(s) of payload type 18, which the rig does not decode";
    assert_eq!(
        media["audio_kept"]["listeners"],
        serde_json::json!([
            { "leg": "A", "lacks": [{ "why": why, "streams": [1] }] },
            { "leg": "B", "lacks": [{ "why": why, "streams": [0] }] }
        ])
    );
    assert!(streams.iter().all(|s| s.get("audio").is_none()), "{media:#}");
}

/// The media cell, each stream with a telephone event of 8 packets 200 ms
/// after its first packet: its copy under `run`'s scratch directory.
pub(crate) fn with_events(run: &str) -> PathBuf {
    let case = scratch(&format!("{run}-case"));
    std::fs::create_dir_all(case.join("resources")).expect("its resources directory");
    for resource in ["offer.sdp", "answer.sdp"] {
        let at = |dir: &Path| dir.join("resources").join(resource);
        std::fs::copy(at(&fixture(CELL)), at(&case)).expect("a resource");
    }
    let text = std::fs::read_to_string(fixture(CELL).join("scenario.json")).expect("the case");
    let mut document: serde_json::Value = serde_json::from_str(&text).expect("it reads");
    for stream in document["media"]["streams"].as_array_mut().expect("its streams") {
        stream["telephone_events"] = serde_json::json!([{"at_us": 200_000, "packets": 8}]);
    }
    let text = serde_json::to_string_pretty(&document).expect("it writes") + "\n";
    std::fs::write(case.join("scenario.json"), text).expect("the case with events");
    case
}

#[test]
fn each_endpoint_hears_the_other_s_event_its_digit_the_one_its_script_played() {
    let (cells, bundles, _) =
        anchored_batch("events", false, &[(with_events("events"), shape_lane())]);
    assert_eq!(cells[0]["exit"], 0, "{cells:?}");
    let media = media(&bundles[0]);
    let streams = media["figures"]["streams"].as_array().expect("its streams");
    assert_eq!(streams.len(), 2, "{media:#}");
    for s in streams {
        let [event] = s["events"].as_array().expect("its events").as_slice() else {
            panic!("one event: {s}")
        };
        assert_eq!(
            (&event["digit"], &event["packets"]),
            (&1.into(), &event["heard_packets"]),
            "{s}"
        );
        assert!(event["packets"].as_u64().unwrap() > 0, "{s}");
        let after = event["after_due_ms"].as_u64().unwrap() - s["first_sent_ms"].as_u64().unwrap();
        assert!((200..240).contains(&after), "200 ms after its first packet: {s}");
        assert_eq!(s["payload_types"], serde_json::json!([0, 101]), "{s}");
        assert!(s.get("longest_lost_ms").is_none(), "nothing lost: {s}");
    }
    for leg in media["figures"]["legs"].as_array().expect("its legs") {
        assert_eq!(leg["heard_events"], serde_json::json!([{"digit": 1, "ended": true}]), "{leg}");
    }
    let text = std::fs::read_to_string(bundles[0].join("verifications.json")).expect("its lines");
    let lines: Vec<serde_json::Value> = serde_json::from_str(&text).expect("a list of lines");
    let deciding = lines.iter().find(|l| l["name"] == "media").expect("the media line");
    let summed = &deciding["detail"]["media"];
    assert_eq!(
        (&deciding["answer"], &summed["band"], &summed["streams"], &summed["unheard"]),
        (&"pass".into(), &"normal".into(), &2.into(), &0.into()),
        "{deciding}"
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

/// The `[wall start, settle]` of the call the bundle at `out` ran, in ms.
fn call_span(out: &Path) -> (i64, i64) {
    let text = std::fs::read_to_string(out.join("timing.json")).expect("the cell's timing.json");
    let timing: serde_json::Value = serde_json::from_str(&text).expect("timing.json reads");
    let started = timing["wall_started_at_ms"].as_i64().expect("its wall start");
    (started, started + timing["settled_at_ms"].as_i64().expect("its settle"))
}

/// Two media cells at once on one fixed called address, told apart by a
/// header: both calls are up together, each endpoint hears the other
/// through the relay, and each cell's RTP ports are its own.
#[test]
#[ignore = "slow lane: real clock >= 1 s"]
fn two_cells_at_once_on_one_called_address_each_hear_audio_both_ways_on_ports_of_their_own() {
    let called = loopback_ports::free_addresses(&[Kind::Udp]).expect("a free loopback address")[0];
    let (cells, bundles, released) =
        anchored_batch_sharing("shared", false, &[shape(), shape()], Some(called));

    let [(a_start, a_settled), (b_start, b_settled)] =
        [call_span(&bundles[0]), call_span(&bundles[1])];
    assert!(a_start < b_settled && b_start < a_settled, "both calls up at once");
    assert_eq!(released.len(), 2, "{released:?}");
    let mut locals = BTreeSet::new();
    for (cell, out) in cells.iter().zip(&bundles) {
        assert_eq!(cell["exit"], 0, "{cells:?}");
        let lines = answers(out);
        for line in ["call", "media"] {
            assert!(lines.contains(&(line.into(), "pass".into())), "{line}: {lines:?}");
        }
        let media = media(out);
        let streams = media["figures"]["streams"].as_array().expect("its streams");
        let heard: Vec<(&str, bool)> = streams
            .iter()
            .map(|s| (s["from_leg"].as_str().unwrap(), s["heard"].as_u64().unwrap() > 0))
            .collect();
        assert_eq!(heard, [("A", true), ("B", true)], "{media}");
        for leg in media["figures"]["legs"].as_array().expect("its legs") {
            let local = leg["local"].as_str().expect("the leg's own address").to_string();
            assert!(locals.insert(local), "an RTP port another cell's leg holds: {leg}");
        }
    }
    assert_eq!(locals.len(), 4, "{locals:?}");
}

/// The media cell written under `dir`, its offer and its answer each
/// stating a second audio stream after the first.
fn two_lines(dir: &Path) -> Cell {
    let from = fixture(CELL);
    let case = dir.join("two-lines");
    std::fs::create_dir_all(case.join("resources")).expect("the case's directory");
    std::fs::copy(from.join("scenario.json"), case.join("scenario.json")).expect("the document");
    for (resource, port) in [("offer.sdp", 49174), ("answer.sdp", 49176)] {
        let text = std::fs::read_to_string(from.join("resources").join(resource)).expect("a body");
        let second = format!("m=audio {port} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n");
        std::fs::write(case.join("resources").join(resource), text + &second).expect("its copy");
    }
    (case, shape_lane())
}

/// The address and RTP port, `ip:port`, of every `m=` line the bundle at
/// `out` sent on legs A and B, each at the session's `c=` address.
fn sent_addresses(out: &Path) -> Vec<String> {
    let mut addresses = Vec::new();
    for leg in ["A", "B"] {
        let path = out.join("recording").join(format!("{leg}.jsonl"));
        let text = std::fs::read_to_string(&path).expect("the leg's recording");
        for line in text.lines() {
            let entry: serde_json::Value = serde_json::from_str(line).expect("a JSON line");
            if entry["dir"] != "out" {
                continue;
            }
            let raw = entry["raw"].as_str().unwrap_or_default();
            let mut at = "";
            for line in raw.lines() {
                if let Some(connection) = line.strip_prefix("c=IN IP4 ") {
                    at = connection;
                } else if let Some(media) = line.strip_prefix("m=audio ") {
                    let port = media.split(' ').next().unwrap_or_default();
                    addresses.push(format!("{at}:{port}"));
                }
            }
        }
    }
    addresses
}

/// Three media cells at once on one fixed called address, each description
/// stating two audio streams: every address and port a cell's descriptions
/// state is its own, four a cell, twelve in all.
#[test]
#[ignore = "slow lane: real clock >= 1 s"]
fn cells_at_once_each_state_ports_of_their_own_for_every_stream_of_a_leg() {
    let called = loopback_ports::free_addresses(&[Kind::Udp]).expect("a free loopback address")[0];
    let cell = two_lines(&scratch("two-lines-case"));
    let cells = [cell.clone(), cell.clone(), cell];
    let (lines, bundles, _) = anchored_batch_sharing("two-lines", false, &cells, Some(called));

    let mut all = BTreeSet::new();
    for out in &bundles {
        let own: BTreeSet<String> = sent_addresses(out).into_iter().collect();
        assert_eq!(own.len(), 4, "{}: {own:?}", out.display());
        all.extend(own);
    }
    assert_eq!(all.len(), 12, "a port two cells state: {all:?}\n{lines:?}");
}
