//! Lint of `paths` (§12.3), on the base document of [`super::lint`], whose
//! legs are A and B.

use serde_json::{json, Value};

use super::lint::{assert_clean, assert_fires};

fn over(legs: Value, hops: Value) -> impl FnOnce(&mut Value) {
    move |document: &mut Value| document["paths"] = json!([{ "legs": legs, "hops": hops }])
}

fn nat(private: Value) -> Value {
    json!({ "kind": "nat", "private": private, "filtered": true })
}

#[test]
fn two_parties_behind_one_translator_on_a_lossy_path_lint_clean() {
    let at = json!({ "step": "s2", "after_us": 1000 });
    let mut translator = nat(json!({ "A": "10.0.0.1", "B": "10.0.0.2" }));
    translator["rebinds"] = json!([at]);
    let hops = json!([
        translator,
        { "kind": "loss", "percent": 5, "burst": 3 },
        { "kind": "outage", "start": at, "lasts_us": 1000 },
        { "kind": "delay", "by_us": 20_000, "jitter_us": 10_000 },
        { "kind": "duplicate", "percent": 10 },
    ]);
    for rule in [
        "path/leg-unknown",
        "path/nat-private",
        "path/step-unknown",
        "path/percent",
        "schema/parse",
    ] {
        assert_clean(rule, over(json!(["A", "B"]), hops.clone()));
    }
}

#[test]
fn a_path_s_legs_are_declared_and_each_on_one_path() {
    assert_fires("path/leg-unknown", over(json!(["Z"]), json!([])));
    assert_fires("path/leg-twice", over(json!(["A", "A"]), json!([])));
}

#[test]
fn a_translator_gives_each_leg_a_private_address_and_stands_alone() {
    let one = nat(json!({ "A": "10.0.0.1" }));
    assert_fires("path/nat-private", over(json!(["A", "B"]), json!([one])));
    assert_fires("path/nat-private", over(json!(["A"]), json!([nat(json!({ "A": "home" }))])));
    assert_fires("path/nat-twice", over(json!(["A"]), json!([one, one])));
}

#[test]
fn a_hop_states_a_share_and_is_timed_from_a_step() {
    assert_fires("path/percent", over(json!(["A"]), json!([{ "kind": "loss", "percent": 101 }])));
    let outage = json!({
        "kind": "outage", "start": { "step": "s99", "after_us": 0 }, "lasts_us": 1
    });
    assert_fires("path/step-unknown", over(json!(["A"]), json!([outage])));
    assert_fires("schema/parse", over(json!(["A"]), json!([{ "kind": "fog" }])));
}

#[test]
fn a_captured_case_states_no_path() {
    assert_fires("path/authored-only", |document: &mut Value| {
        document["case"]["source"] =
            json!({ "capture": "c.pcap.gz", "call_groups": [3], "anonymized": true });
        document["case"]["origin"] = json!("capture");
        over(json!(["A"]), json!([]))(document);
    });
}
