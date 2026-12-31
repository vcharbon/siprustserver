//! A message a deviation states, on the simulated lane against the plain
//! system: beside alice's call to bob, alice sends an INVITE whose Via the
//! document leaves out (the breach is the test's purpose). The call passes, the
//! audit charges the breach to alice's side and never to the system, and the
//! document's own statement of it cancels the finding.

use std::path::{Path, PathBuf};

use pivot_replay::plain::PlainB2bua;
use pivot_replay::spec::RunSpec;
use pivot_replay::{execute_on, exit_code};
use serde_json::{json, Value};

fn read(path: &Path) -> Value {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_str(&text).expect("JSON")
}

/// Run the cell under a directory named for `run`, stating `violations`, and
/// return the findings of its audit on the breach.
fn findings(run: &str, violations: Value) -> Vec<Value> {
    let root =
        std::env::temp_dir().join(format!("pivot-replay-as-sent-{run}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let (case, out) = (root.join("case"), root.join("out"));
    std::fs::create_dir_all(case.join("resources")).expect("the case directory");
    std::fs::create_dir_all(&out).expect("the bundle directory");
    let fixture =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/cells/alice-calls-bob");
    for sdp in ["offer.sdp", "answer.sdp"] {
        std::fs::copy(fixture.join("resources").join(sdp), case.join("resources").join(sdp))
            .expect("a resource");
    }
    let mut document = read(&fixture.join("scenario.json"));
    document["legs"]
        .as_array_mut()
        .unwrap()
        .push(json!({ "id": "C", "actor": "caller", "dir": "out" }));
    document["flow"].as_array_mut().unwrap().push(json!({
        "id": "x1", "leg": "C", "op": "send",
        "delay": { "compressible": true, "from": "step:s13", "ms": 100, "timer_linked": false },
        "msg": { "method": "INVITE", "ruri": { "frozen": "sip:biloxi.example.com" },
                 "from": { "frozen": "sip:alice@atlanta.example.com" },
                 "to": { "frozen": "sip:biloxi.example.com" } }
    }));
    document["deviations"] =
        json!([{ "id": "d1", "kind": "stated-lines", "step": "x1", "omit": ["Via"] }]);
    document["rfc_violations"] = violations;
    document["postconditions"]["silent_ms"] = json!(2000);
    std::fs::write(case.join("scenario.json"), document.to_string()).expect("the document");
    let spec: RunSpec = serde_json::from_value(json!({
        "case": case, "out_dir": out,
        "lane": { "kind": "simulated", "egress_endpoint": "callee",
                  "ingress": "192.0.2.50:5060", "called_side": "192.0.2.51:5060" },
        "run": { "timing_tolerance_ms": 20,
                 "endpoint_addresses": { "caller": "192.0.2.61:5060", "callee": "192.0.2.60:5070" } }
    }))
    .expect("a run-spec");
    let result = execute_on(&spec, &PlainB2bua::default());
    let verdict = std::fs::read_to_string(out.join("verdict.json"));
    assert_eq!(exit_code(&result), 0, "{:?} {verdict:?}", result.as_ref().err());
    let audit = read(&out.join("rfc.json"));
    audit["findings"].as_array().expect("findings").clone()
}

#[test]
fn a_breach_the_document_states_is_its_partys_and_never_the_systems() {
    const RULE: &str = "branch-prefix";
    let breach = |found: Vec<Value>| -> Value {
        assert!(found.iter().all(|f| f["gating"] == false), "{found:#?}");
        let of_rule: Vec<Value> = found.into_iter().filter(|f| f["rule"] == RULE).collect();
        assert_eq!(of_rule.len(), 1, "{of_rule:#?}");
        assert_eq!(of_rule[0]["actor"], "caller");
        of_rule[0].clone()
    };
    let unstated = breach(findings("unstated", json!([])));
    assert_eq!(unstated["source_fault"], true, "{unstated:#?}");

    let entry = json!([{ "emitter": "caller", "rule": RULE, "step": "x1" }]);
    let stated = breach(findings("stated", entry));
    assert_eq!(stated["cancelled_by"], "rfc_violations: branch-prefix at x1 by caller");
}
