//! The simulated lane whose block states where its system takes SIP from each
//! side: the plain system serves the stated ingress, where Alice dials, and a
//! home at the called side, which dials Bob; the cell passes, and Bob's BYE
//! reaches the called side. The same cell against a system dialling Bob from
//! its ingress fails at the per-side source check with every message of the
//! call delivered. A caller stated at port 0 is placed on the fabric, a block
//! naming a lane the system does not stand is refused before anything runs,
//! and the command line refuses a lane no system is registered under.

use std::path::{Path, PathBuf};

use pivot_replay::plain::PlainB2bua;
use pivot_replay::spec::RunSpec;
use pivot_replay::{cli, execute_on, exit_code, Failure};
use pivot_schema::bundle::{RunVerdict, VerdictStatus};

/// Where the lane states its system takes SIP from the caller's side.
const INGRESS: &str = "192.0.2.50:5060";

/// Where the lane states its system takes SIP from the called side.
const CALLED_SIDE: &str = "192.0.2.51:5060";

/// The alice-calls-bob fixture on a simulated lane whose block is `lane`
/// beside its egress, the caller stated at `caller`, its bundle under a fresh
/// directory named for `run`.
fn spec(run: &str, lane: serde_json::Value, caller: &str) -> RunSpec {
    let out = std::env::temp_dir().join(format!("pivot-replay-sides-{run}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out);
    std::fs::create_dir_all(&out).expect("the bundle directory");
    let case =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/cells/alice-calls-bob");
    let mut block = serde_json::json!({ "kind": "simulated", "egress_endpoint": "callee" });
    block.as_object_mut().expect("an object").extend(lane.as_object().expect("an object").clone());
    serde_json::from_value(serde_json::json!({
        "case": case,
        "out_dir": out,
        "lane": block,
        "run": {
            "timing_tolerance_ms": 20,
            "endpoint_addresses": { "caller": caller, "callee": "192.0.2.60:5070" }
        }
    }))
    .expect("a run-spec")
}

/// A lane block stating both sides.
fn two_sides() -> serde_json::Value {
    serde_json::json!({ "ingress": INGRESS, "called_side": CALLED_SIDE })
}

fn verdict(out: &Path) -> RunVerdict {
    let text = std::fs::read_to_string(out.join("verdict.json")).expect("verdict.json");
    serde_json::from_str(&text).expect("a verdict")
}

/// Each request leg `leg` took, as its method and the address it came from,
/// read off the bundle's recording.
fn requests_from(out: &Path, leg: &str) -> Vec<(String, String)> {
    let text = std::fs::read_to_string(out.join(format!("recording/{leg}.jsonl")))
        .unwrap_or_else(|e| panic!("the leg {leg}: {e}"));
    text.lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("a JSON line"))
        .filter(|message| message["dir"] == "in")
        .filter_map(|message| {
            let raw = message["raw"].as_str().expect("the message's text");
            let method = raw.split(' ').next().filter(|m| !m.starts_with("SIP/"))?;
            Some((method.to_string(), message["peer"].as_str().unwrap_or_default().to_string()))
        })
        .collect()
}

#[test]
fn a_system_dialling_from_its_called_side_passes_the_two_sided_cell() {
    let spec = spec("two-sided", two_sides(), "192.0.2.61:5060");
    let result = execute_on(&spec, &PlainB2bua::default());
    assert_eq!(
        exit_code(&result),
        0,
        "{:?}",
        std::fs::read_to_string(spec.out_dir.join("verdict.json"))
    );
    assert_eq!(verdict(&spec.out_dir).status, VerdictStatus::Ok);
}

#[test]
fn a_system_dialling_from_its_ingress_fails_the_per_side_source_check() {
    let spec = spec("one-sided", two_sides(), "192.0.2.61:5060");
    let result = execute_on(&spec, &PlainB2bua::dialling_from_its_ingress());
    assert_eq!(exit_code(&result), 1, "{:?}", result.as_ref().err());
    let text = std::fs::read_to_string(spec.out_dir.join("verdict.json")).expect("verdict.json");
    let verdict: serde_json::Value = serde_json::from_str(&text).expect("a verdict");
    let failures = verdict["failures"].as_array().expect("the failures");
    assert_eq!(failures.len(), 1, "{failures:#?}");
    assert_eq!(failures[0]["site"], "per-side source", "{failures:#?}");
    assert!(
        requests_from(&spec.out_dir, "B").iter().any(|(method, _)| method == "INVITE"),
        "Bob took the INVITE: the call itself went through"
    );
}

#[test]
fn a_caller_stated_at_port_zero_is_placed_on_the_fabric() {
    let spec = spec("placed", two_sides(), "192.0.2.61:0");
    let result = execute_on(&spec, &PlainB2bua::default());
    assert_eq!(
        exit_code(&result),
        0,
        "{:?}",
        std::fs::read_to_string(spec.out_dir.join("verdict.json"))
    );
}

#[test]
fn a_block_naming_another_lane_is_refused_before_anything_runs() {
    let spec = spec("named", serde_json::json!({ "name": "elsewhere" }), "192.0.2.61:5060");
    let result = execute_on(&spec, &PlainB2bua::default());
    assert!(matches!(result, Err(Failure::Refused(_))), "{:?}", result.err());
    assert!(!spec.out_dir.join("verdict.json").exists(), "nothing ran");
}

#[test]
fn the_command_line_refuses_a_lane_no_system_is_registered_under() {
    let spec = spec("unregistered", serde_json::json!({ "name": "elsewhere" }), "192.0.2.61:5060");
    let result = cli::execute_registered(&spec, &[&PlainB2bua::default()]);
    match result {
        Err(Failure::Refused(text)) => assert!(text.contains("elsewhere"), "{text}"),
        other => panic!("refused, not {:?}", other.map(|s| s.verdict)),
    }
}
