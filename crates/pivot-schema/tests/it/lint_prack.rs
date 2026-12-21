//! Lint of a PRACK a party sends (RFC 3262 §7.2), on the base document of
//! [`super::lint`]: its RAck names a reliable provisional the leg received, so
//! one sent where the leg received none has nothing to acknowledge.

use serde_json::{json, Value};

use super::lint::{assert_clean, assert_fires};

const RULE: &str = "prack/no-reliable-provisional";

/// One step on leg A, after the base document's two.
fn on_a(id: &str, op: &str, msg: Value) -> Value {
    let mut step = json!({
        "id": id, "leg": "A", "op": op, "msg": msg,
        "delay": { "ms": 0, "from": "trigger", "compressible": true, "timer_linked": false }
    });
    if op == "expect" {
        step["check"] = json!("assert");
    }
    step
}

fn push(document: &mut Value, steps: impl IntoIterator<Item = Value>) {
    document["flow"].as_array_mut().expect("a flow").extend(steps);
}

fn provisional(id: &str, extra: Value) -> Value {
    let mut msg = json!({ "status": 183, "reason": "Session Progress", "cseq-method": "INVITE" });
    for (key, value) in extra.as_object().expect("fields") {
        msg[key] = value.clone();
    }
    on_a(id, "expect", msg)
}

fn prack(id: &str) -> Value {
    on_a(id, "send", json!({ "method": "PRACK" }))
}

#[test]
fn a_prack_on_a_leg_that_received_no_provisional_is_refused() {
    assert_fires(RULE, |d| push(d, [prack("s3")]));
}

#[test]
fn a_prack_after_an_unreliable_provisional_is_refused() {
    assert_fires(RULE, |d| push(d, [provisional("s3", json!({})), prack("s4")]));
}

#[test]
fn a_prack_before_the_reliable_provisional_it_would_acknowledge_is_refused() {
    let reliable = json!({ "headers": [{ "name": "RSeq", "value": "1" }] });
    assert_fires(RULE, |d| push(d, [prack("s3"), provisional("s4", reliable)]));
}

#[test]
fn a_prack_after_a_reliable_provisional_lints_clean() {
    let stated = json!({ "headers": [{ "name": "RSeq", "value": "1" }] });
    assert_clean(RULE, |d| push(d, [provisional("s3", stated), prack("s4")]));
    let present = json!({ "headers-present": ["rseq"] });
    assert_clean(RULE, |d| push(d, [provisional("s3", present), prack("s4")]));
}

#[test]
fn a_prack_stating_its_own_rack_lints_clean() {
    let stated = on_a(
        "s3",
        "send",
        json!({ "method": "PRACK", "headers": [{ "name": "RAck", "value": "1 1 INVITE" }] }),
    );
    assert_clean(RULE, |d| push(d, [stated]));
}
