//! Lint of the as-sent deviations (`stated-lines`, `raw-message`) and of the
//! accessors their own step reads, on the base document of [`super::lint`] (A
//! sends the INVITE `s1`, B expects it as `s2`).

use pivot_schema::lint::lint_str;
use pivot_schema::PivotV3;
use serde_json::{json, Value};

use super::lint::{assert_clean, assert_fires, captured_base};

/// The base document with the as-sent deviation `fields` on `s1`.
fn deviating(document: &mut Value, fields: Value) {
    let mut deviation = json!({ "id": "d1", "step": "s1" });
    deviation.as_object_mut().expect("an object").extend(fields.as_object().unwrap().clone());
    document["deviations"] = json!([deviation]);
}

fn lines(lines: Value) -> Value {
    json!({ "kind": "stated-lines", "lines": lines })
}

fn raw() -> Value {
    json!({ "kind": "raw-message", "ref": "resources/invite.sip" })
}

/// The base document whose `s1` is sent raw.
fn sent_raw(document: &mut Value) {
    deviating(document, raw());
    document["flow"][0]["msg"] = json!({ "method": "INVITE" });
}

#[test]
fn each_misuse_of_an_as_sent_deviation_is_its_own_finding() {
    let length = json!({ "name": "Content-Length", "value": "9" });
    let start = json!({ "name": "start-line", "value": "INVITE sip:a@pivot.invalid SIP/2.0" });
    for (rule, fields) in [
        ("deviation/as-sent-payload-missing", json!({ "kind": "stated-lines" })),
        ("deviation/as-sent-payload-missing", json!({ "kind": "raw-message" })),
        (
            "deviation/as-sent-payload-unread",
            json!({ "kind": "suppress-auto", "omit": ["Call-ID"] }),
        ),
        (
            "deviation/as-sent-payload-unread",
            json!({ "kind": "raw-message", "ref": "resources/a", "omit": ["Call-ID"] }),
        ),
        (
            "deviation/as-sent-not-a-send",
            json!({ "kind": "stated-lines", "step": "s2", "omit": ["Call-ID"] }),
        ),
        ("deviation/raw-message-content", raw()),
        ("deviation/line-not-tier1", lines(json!([{ "name": "Subject", "value": "a" }]))),
        ("deviation/line-not-tier1", json!({ "kind": "stated-lines", "omit": ["start-line"] })),
        (
            "deviation/line-stated-and-omitted",
            json!({ "kind": "stated-lines", "lines": [length], "omit": ["l"] }),
        ),
        ("deviation/start-line-twice", lines(json!([start, start]))),
    ] {
        assert_fires(rule, |d| deviating(d, fields.clone()));
        assert_clean(rule, |d| deviating(d, lines(json!([length, start]))));
        assert_clean(rule, sent_raw);
    }
}

#[test]
fn a_raw_datagram_goes_out_once_from_a_scripted_step() {
    const RULE: &str = "deviation/raw-message-stack-owned";
    for (field, value) in [("retransmits", json!(2)), ("auto", json!(true))] {
        assert_fires(RULE, |d| {
            sent_raw(d);
            d["flow"][0][field] = value.clone();
        });
    }
}

#[test]
fn an_as_sent_deviation_shares_its_step_with_none_it_would_silence() {
    const RULE: &str = "deviation/as-sent-combined";
    let beside = |d: &mut Value, line: &str| {
        deviating(d, lines(json!([{ "name": line, "value": "1" }])));
        let cseq = json!({ "id": "d2", "kind": "cseq-override", "step": "s1", "value": 7 });
        d["deviations"].as_array_mut().expect("deviations").push(cseq);
    };
    assert_fires(RULE, |d| beside(d, "CSeq"));
    assert_clean(RULE, |d| beside(d, "Content-Length"));
    assert_fires(RULE, |d| {
        sent_raw(d);
        let twice = json!({ "id": "d2", "kind": "stated-lines", "step": "s1", "omit": ["Via"] });
        d["deviations"].as_array_mut().expect("deviations").push(twice);
    });
}

/// The message being sent is read by the lines of its own step alone, and a
/// body's length by nothing else.
#[test]
fn a_step_reads_the_message_it_sends_in_its_own_stated_lines_alone() {
    let own = |d: &mut Value| {
        deviating(
            d,
            lines(json!([
                { "name": "Via", "value": "SIP/2.0/UDP 192.0.2.1;branch=${step:s1.via-branch}" },
                { "name": "Content-Length", "value": "${step:s1.body-length}" }
            ])),
        )
    };
    let elsewhere = |text: &'static str| {
        move |d: &mut Value| {
            d["flow"][0]["msg"]["headers"] = json!([{ "name": "Subject", "value": text }])
        }
    };
    for rule in ["accessor/body-length-elsewhere", "accessor/forward-step"] {
        assert_clean(rule, own);
    }
    assert_fires("accessor/body-length-elsewhere", elsewhere("${step:s1.body-length}"));
    assert_fires("accessor/forward-step", elsewhere("${step:s1.via-branch}"));
}

/// A document whose leg opens with an OPTIONS dials nobody: it declares no
/// call, freezes its addresses, and lints clean.
fn own_document() -> Value {
    json!({
        "pivot_version": 3,
        "case": { "id": "options", "title": "a ping", "family": "transparent",
                  "variant": "repro", "origin": "authored", "lanes": { "upstream-fake": "ok" } },
        "identities": [], "calls": [],
        "endpoints": [{ "id": "ep0", "observed": "127.0.0.1:5060", "side": "peer",
                        "binding": "dedicated" }],
        "actors": [{ "id": "uac1", "kind": "uac", "endpoint": "ep0" }],
        "legs": [{ "id": "A", "actor": "uac1", "dir": "out" }],
        "flow": [{
            "id": "s1", "leg": "A", "op": "send",
            "msg": { "method": "OPTIONS", "ruri": { "frozen": "sip:pivot.invalid" },
                     "from": { "frozen": "sip:a@pivot.invalid" },
                     "to": { "frozen": "sip:pivot.invalid" } },
            "delay": { "ms": 0, "from": "trigger", "compressible": true, "timer_linked": false }
        }],
        "postconditions": { "silent_ms": 1000, "cdr": { "absent": "no call is placed" } },
        "timing": { "expect_budget_ms": 32000, "settle_budget_ms": 32000 }
    })
}

#[test]
fn a_leg_that_opens_with_another_request_than_an_invite_lints_clean() {
    let report = lint_str(&own_document().to_string());
    assert!(report.rules().is_empty(), "{}", report.render());
}

#[test]
fn a_silence_of_no_time_is_no_silence() {
    let mut document = own_document();
    document["postconditions"]["silent_ms"] = json!(0);
    assert!(PivotV3::from_json(&document.to_string()).is_err());
}

#[test]
fn a_captured_document_states_neither_a_message_as_sent_nor_a_silence() {
    assert_fires("subset/as-sent", |d| {
        captured_base(d);
        deviating(d, json!({ "kind": "stated-lines", "omit": ["Max-Forwards"] }));
    });
    assert_fires("subset/silent", |d| {
        captured_base(d);
        d["postconditions"]["silent_ms"] = json!(1000);
    });
}
