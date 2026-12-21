//! Lint of a send its party's stack refuses to build, on the base document of
//! [`super::lint`] (A sends the INVITE `s1`, B expects it as `s2`).

use serde_json::{json, Value};

use super::lint::{assert_clean, assert_fires};

/// The base document's INVITE send, stating `headers`.
fn invite_stating(document: &mut Value, headers: Value) {
    document["flow"][0]["msg"]["headers"] = headers;
}

fn step(id: &str, leg: &str, op: &str, msg: Value) -> Value {
    let mut step = json!({
        "id": id, "leg": leg, "op": op, "msg": msg,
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

#[test]
fn a_stated_max_forwards_past_255_is_refused() {
    const RULE: &str = "send/header-unreadable";
    assert_fires(RULE, |d| invite_stating(d, json!([{ "name": "Max-Forwards", "value": "256" }])));
    assert_clean(RULE, |d| invite_stating(d, json!([{ "name": "Max-Forwards", "value": "69" }])));
}

#[test]
fn a_stated_line_its_stack_cannot_write_is_refused_unless_a_deviation_names_it() {
    const RULE: &str = "send/header-unreadable";
    let bad = json!([{ "name": "Expires", "value": "60\r\nX-Injected: 1" }]);
    assert_fires(RULE, |d| invite_stating(d, bad.clone()));
    assert_clean(RULE, |d| {
        invite_stating(d, bad.clone());
        d["deviations"] = json!([{
            "id": "d1", "kind": "malformed-header", "step": "s1", "header": "Expires",
            "preserve": ["header-value"]
        }]);
    });
    assert_clean(RULE, |d| {
        invite_stating(d, json!([{ "name": "Expires", "value": "${step:s0.expires}" }]))
    });
    assert_clean(RULE, |d| invite_stating(d, json!([{ "name": "Expires", "value": "60" }])));
}

#[test]
fn a_single_valued_header_stated_twice_is_refused_and_a_list_header_is_not() {
    const RULE: &str = "send/header-repeated";
    let twice = |name: &str, value: &str| json!([{ "name": name, "value": value }, { "name": name, "value": value }]);
    assert_fires(RULE, |d| invite_stating(d, twice("Expires", "60")));
    assert_clean(RULE, |d| invite_stating(d, twice("Supported", "timer")));
}

#[test]
fn a_reliable_provisional_sent_with_no_rseq_is_refused() {
    const RULE: &str = "send/rseq-missing";
    let provisional = |headers: Value| {
        step(
            "s3",
            "B",
            "send",
            json!({
                "status": 183, "reason": "Session Progress", "cseq-method": "INVITE", "headers": headers
            }),
        )
    };
    let require = json!({ "name": "Require", "value": "100rel" });
    assert_fires(RULE, |d| push(d, [provisional(json!([require.clone()]))]));
    assert_clean(RULE, |d| {
        push(d, [provisional(json!([require.clone(), { "name": "RSeq", "value": "1" }]))])
    });
    assert_clean(RULE, |d| push(d, [provisional(json!([]))]));
}

#[test]
fn a_cseq_override_on_the_ack_to_a_non_2xx_final_is_refused() {
    const RULE: &str = "send/cseq-override-on-absorbed-ack";
    let after = |status: u16| {
        move |d: &mut Value| {
            push(
                d,
                [
                    step("s3", "A", "expect", json!({ "status": status, "cseq-method": "INVITE" })),
                    step("s4", "A", "send", json!({ "method": "ACK" })),
                ],
            );
            d["deviations"] = json!([{ "id": "d1", "kind": "cseq-override", "leg": "A", "step": "s4", "value": 5 }]);
        }
    };
    assert_fires(RULE, after(486));
    assert_clean(RULE, after(200));
}
