//! The simulated lane in shape mode: alice calls bob through the plain
//! system on its fabric, under the paused clock, each endpoint saying 600 ms
//! of synthetic audio where the document's streams state it, played on the
//! fabric through the system's media plane. Each endpoint hears the other,
//! the cell's `media` line passes on its `media.json`, and the descriptions
//! each leg took state the other endpoint's player, the plain worker passing
//! them on as it took them. A lane asking for media under the `verbatim`
//! plane is refused before anything runs, and a lane asking for none leaves
//! no media file.

use std::net::SocketAddr;
use std::path::Path;

use pivot_replay::plain::PlainB2bua;
use pivot_replay::spec::RunSpec;
use pivot_replay::{execute_on, exit_code, Failure};

use crate::plain_batch::{answers, fixture, scratch};
use crate::shape_media::media;

const CELL: &str = "alice-calls-bob-with-media";

/// The media cell on a simulated lane whose block adds `lane`, its bundle
/// under a fresh directory named for `run`.
pub(crate) fn spec(run: &str, lane: serde_json::Value) -> RunSpec {
    let out = scratch(&format!("simulated-media-{run}"));
    let mut block = serde_json::json!({
        "kind": "simulated",
        "ingress": "192.0.2.50:5060",
        "called_side": "192.0.2.51:5060",
        "egress_endpoint": "callee"
    });
    block.as_object_mut().expect("an object").extend(lane.as_object().expect("an object").clone());
    serde_json::from_value(serde_json::json!({
        "case": fixture(CELL),
        "out_dir": out,
        "lane": block,
        "run": {
            "timing_tolerance_ms": 20,
            "endpoint_addresses": { "caller": "192.0.2.61:5060", "callee": "192.0.2.60:5070" }
        }
    }))
    .expect("a run-spec")
}

pub(crate) fn verdict_text(out: &Path) -> String {
    std::fs::read_to_string(out.join("verdict.json")).unwrap_or_default()
}

#[test]
fn each_endpoint_hears_the_other_on_the_fabric_and_the_media_line_passes() {
    let spec = spec("shape", serde_json::json!({ "sdp": "rewrite", "media": "shape" }));
    let result = execute_on(&spec, &PlainB2bua::default());
    assert_eq!(exit_code(&result), 0, "{}", verdict_text(&spec.out_dir));
    let lines = answers(&spec.out_dir);
    for line in ["call", "media", "media-mode", "media-rules"] {
        assert!(lines.contains(&(line.into(), "pass".into())), "{line}: {lines:?}");
    }
    let media = media(&spec.out_dir);
    assert_eq!((&media["mode"], &media["audio"]), (&"shape".into(), &"synthetic".into()));
    let streams = media["figures"]["streams"].as_array().expect("its streams");
    assert_eq!(streams.len(), 2, "{streams:#?}");
    for s in streams {
        assert_eq!((&s["cut"], &s["lost"]), (&"normal".into(), &"normal".into()), "{s}");
        assert_eq!(s["heard"].as_u64(), Some(30), "its 30 packets: {s}");
    }
    let legs = media["figures"]["legs"].as_array().expect("its legs");
    let locals: Vec<SocketAddr> =
        legs.iter().map(|leg| leg["local"].as_str().unwrap().parse().unwrap()).collect();
    for (at, leg) in legs.iter().enumerate() {
        let stated: Vec<SocketAddr> = leg["stated"]
            .as_array()
            .expect("the addresses stated")
            .iter()
            .map(|s| s.as_str().unwrap().parse().unwrap())
            .collect();
        assert_eq!(stated, [locals[1 - at]], "each leg is told the other's player: {leg}");
    }
}

#[test]
fn a_lane_asking_for_media_under_the_verbatim_plane_is_refused() {
    let spec = spec("verbatim", serde_json::json!({ "media": "shape" }));
    let result = execute_on(&spec, &PlainB2bua::default());
    match result {
        Err(Failure::Refused(text)) => assert!(text.contains("rewrite"), "{text}"),
        other => panic!("refused, not {:?}", other.map(|s| s.verdict)),
    }
}

#[test]
fn a_lane_asking_for_no_media_leaves_no_media_file() {
    let spec = spec("none", serde_json::json!({ "sdp": "rewrite" }));
    let result = execute_on(&spec, &PlainB2bua::default());
    assert_eq!(exit_code(&result), 0, "{}", verdict_text(&spec.out_dir));
    assert!(!spec.out_dir.join("media.json").exists(), "no media played");
}
