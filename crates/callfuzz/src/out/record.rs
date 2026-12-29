//! A failed call-outcome record, and a call its run lost count of, as their
//! findings: one mapping whatever lane judged the run, so one failure mode
//! signs alike on every lane.

use serde_json::Value;

use super::finding::{seed_text, Finding, TIMEOUT};
use crate::heard::{Line, MEDIA};
use crate::join::Joined;

/// The check of a call's outcome record: an ending its call accepts, no
/// failure its draw did not ask for, the final inside its bound.
pub const OUTCOME: &str = "outcome";

/// The check of the run's own files: each call drawn recorded once, no line
/// of the message log lost.
pub const ACCOUNTING: &str = "accounting";

/// The clause of a call that ended as it may not: what the call came to,
/// after whatever else it showed.
pub const ENDING: &str = "ending";

/// The findings of a joined line (`{record, seed, draw, unasked,
/// late_final}`, [`crate::join()`]): its ending when the call does not accept
/// it (`producer_verdict` neither `ok:` nor `degraded:`), each failure of
/// `unasked`, and its `late_final`. A passing line has none. Each is dated
/// where the record states when it was seen: the ending by the final the call
/// does not accept, any other not at all, what the call came to.
pub fn record_findings(line: &Value) -> Vec<Finding> {
    let record = &line["record"];
    let call = call_of(OUTCOME, line);
    let mut out = Vec::new();
    let verdict = record["producer_verdict"].as_str().unwrap_or_default();
    if !(verdict.starts_with("ok:") || verdict.starts_with("degraded:")) {
        let fields = ["ending", "final_code", "reason"].map(|k| scalar(&record[k]));
        out.push(Finding {
            clause: ENDING.into(),
            rule: Some(verdict.to_string()),
            expected: Some("an ok: or degraded: ending".into()),
            observed: Some(fields.into_iter().flatten().collect::<Vec<_>>().join(" ")),
            at_ms: refused_at(record),
            ..call.clone()
        });
    }
    for f in line["unasked"].as_array().into_iter().flatten() {
        out.push(failure(f, &call));
    }
    if let Some((took, bound)) = late_final(&line["late_final"]) {
        out.push(Finding {
            clause: "late_final".into(),
            expected: Some(format!("the final within {bound} ms of the INVITE")),
            observed: Some(format!("the final {took} ms after it")),
            at_ms: record["setup_ended_at_ms"].as_u64(),
            ..call
        });
    }
    out
}

/// The findings of the call `heard` states, whose joined line is `line`:
/// those of its audio, the call named as its record's findings name it.
pub fn heard_findings(line: &Value, heard: &Line) -> Vec<Finding> {
    named(MEDIA, line, &heard.findings)
}

/// What `check` found on the call of the joined line `line`, the call named
/// as its record's findings name it.
pub fn named(check: &str, line: &Value, found: &[Finding]) -> Vec<Finding> {
    let call = call_of(check, line);
    let named = |f: &Finding| Finding {
        clause: f.clause.clone(),
        rule: f.rule.clone(),
        expected: f.expected.clone(),
        observed: f.observed.clone(),
        at_ms: f.at_ms,
        ..call.clone()
    };
    found.iter().map(named).collect()
}

/// A finding of `check` on the call of the joined line `line`.
fn call_of(check: &str, line: &Value) -> Finding {
    let record = &line["record"];
    let text = |v: &Value| v.as_str().map(str::to_string);
    Finding {
        check: check.into(),
        shape: text(&record["shape"]),
        phase: text(&record["phase_reached"]),
        seed: text(&line["seed"]),
        call_id: text(&record["call_id"]),
        draw: text(&line["draw"]),
        ..Finding::default()
    }
}

/// The findings of a run whose records and draws do not match one to one
/// ([`crate::join()`]): each record no draw names, and each draw no record
/// names, its call drawn and never recorded.
pub fn join_findings(joined: &Joined) -> Vec<Finding> {
    let found = |clause: &str, observed: &str| Finding {
        check: ACCOUNTING.into(),
        clause: clause.into(),
        observed: Some(observed.into()),
        ..Finding::default()
    };
    let unjoined = joined.unjoined.iter().map(|record| Finding {
        call_id: record["call_id"].as_str().map(str::to_string),
        ..found("unjoined", "a record no draw names")
    });
    let undrawn = joined.undrawn.iter().map(|d| Finding {
        seed: Some(seed_text(d.seed)),
        call_id: Some(d.call_id.clone()),
        draw: Some(d.desc.clone()),
        ..found("undrawn", "a draw no record names")
    });
    unjoined.chain(undrawn).collect()
}

/// The `rule` a call-outcome record gives a step of an answered call that
/// waited in vain.
const STEP_TIMEOUT: &str = "step-timeout";

/// One `failures` entry of the record: its kind the clause, a
/// [`STEP_TIMEOUT`] the [`TIMEOUT`] clause; its rule, or the method and code
/// of a refused in-dialog request, the rule; its leg and step the step.
fn failure(f: &Value, call: &Finding) -> Finding {
    let method_code = match (f["method"].as_str(), scalar(&f["code"])) {
        (Some(method), Some(code)) => Some(format!("{method} {code}")),
        (Some(method), None) => Some(method.to_string()),
        (None, code) => code,
    };
    let step: Vec<&str> = [&f["leg"], &f["step"]].into_iter().filter_map(Value::as_str).collect();
    let clause = match f["rule"].as_str() {
        Some(STEP_TIMEOUT) => TIMEOUT,
        _ => f["kind"].as_str().unwrap_or("failure"),
    };
    Finding {
        clause: clause.to_string(),
        rule: f["rule"].as_str().map(str::to_string).or(method_code),
        step: (!step.is_empty()).then(|| step.join(":")),
        observed: f["detail"].as_str().map(str::to_string),
        at_ms: seen_at(f),
        ..call.clone()
    }
}

/// When the final a call does not accept (`status_<code>`) ended its setup.
fn refused_at(record: &Value) -> Option<u64> {
    let refused = record["producer_verdict"].as_str()?.starts_with("status_");
    let setup = refused && record["answered_at_ms"].is_null();
    setup.then(|| record["setup_ended_at_ms"].as_u64())?
}

/// When a `failures` entry was seen on the wire: the message its RFC check
/// names (`wire_at_ms`), else its own instant, but for a `protocol` entry of
/// no step, a check read once the call is over.
fn seen_at(f: &Value) -> Option<u64> {
    let read_at_the_end = f["kind"] == "protocol" && f["step"].is_null();
    let own = || f["at_ms"].as_u64().filter(|_| !read_at_the_end);
    f["wire_at_ms"].as_u64().or_else(own)
}

fn late_final(v: &Value) -> Option<(i64, i64)> {
    Some((v["took_ms"].as_i64()?, v["bound_ms"].as_i64()?))
}

/// A string or number as text; `None` for null or absent.
fn scalar(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn line(verdict: &str, unasked: Value, late: Value) -> Value {
        json!({
            "record": {"call_id": "c1", "shape": "s", "phase_reached": "answered",
                       "producer_verdict": verdict, "ending": "rejected", "final_code": 480,
                       "reason": "q.850;cause=18"},
            "seed": "0x1", "draw": "d", "unasked": unasked, "late_final": late,
        })
    }

    /// An ending the call does not accept, each unasked failure and a late
    /// final are a finding each, every one naming the call and its draw.
    #[test]
    fn each_reason_a_record_fails_is_a_finding() {
        let unasked = json!([
            {"kind": "dialog_request", "method": "INFO", "code": 500, "leg": "bob"},
            {"kind": "protocol", "rule": "sdp-origin-continuity", "step": "ring#0",
             "detail": "o= changed"},
        ]);
        let found =
            record_findings(&line("status_480", unasked, json!({"took_ms": 9, "bound_ms": 5})));
        let rows: Vec<(&str, Option<&str>, Option<&str>)> = found
            .iter()
            .map(|f| (f.clause.as_str(), f.rule.as_deref(), f.step.as_deref()))
            .collect();
        assert_eq!(
            rows,
            [
                ("ending", Some("status_480"), None),
                ("dialog_request", Some("INFO 500"), Some("bob")),
                ("protocol", Some("sdp-origin-continuity"), Some("ring#0")),
                ("late_final", None, None),
            ]
        );
        assert_eq!(found[0].observed.as_deref(), Some("rejected 480 q.850;cause=18"));
        assert_eq!(found[2].observed.as_deref(), Some("o= changed"));
        assert!(found.iter().all(|f| f.check == OUTCOME
            && f.seed.as_deref() == Some("0x1")
            && f.call_id.as_deref() == Some("c1")
            && f.shape.as_deref() == Some("s")
            && f.phase.as_deref() == Some("answered")
            && f.draw.as_deref() == Some("d")));
    }

    /// A finding is dated by the message at fault, by the refusal seen, or by
    /// the final that ended the call; a check read at the end that names no
    /// message is not dated.
    #[test]
    fn a_finding_is_dated_where_the_record_says_when_it_was_seen() {
        let mut line = line(
            "status_480",
            json!([
                {"kind": "protocol", "rule": "r", "step": null, "at_ms": 90, "wire_at_ms": 20},
                {"kind": "protocol", "rule": "r", "step": null, "at_ms": 90},
                {"kind": "dialog_request", "method": "INFO", "code": 481, "at_ms": 30},
                {"kind": "protocol", "rule": STEP_TIMEOUT, "step": "ringing", "at_ms": 90},
            ]),
            Value::Null,
        );
        line["record"]["setup_ended_at_ms"] = json!(70);
        let dates =
            |line: &Value| record_findings(line).iter().map(|f| f.at_ms).collect::<Vec<_>>();
        assert_eq!(dates(&line), [Some(70), Some(20), None, Some(30), Some(90)]);
        line["record"]["producer_verdict"] = json!("rfc_audit_fail");
        assert_eq!(dates(&line)[0], None, "what its other findings made of the call");
    }

    /// A step timeout is a [`TIMEOUT`], one signature whatever step waited;
    /// a dialog never released keeps its kind and is another.
    #[test]
    fn a_step_timeout_signs_alike_on_every_step() {
        let failure = |rule: &str, step: &str| json!({"kind": "protocol", "rule": rule, "step": step, "detail": "x"});
        let unasked = json!([
            failure(STEP_TIMEOUT, "established"),
            failure(STEP_TIMEOUT, "ringing"),
            failure("never-released", "established"),
        ]);
        let found = record_findings(&line("failed", unasked, Value::Null));
        let clauses: Vec<&str> = found.iter().map(|f| f.clause.as_str()).collect();
        assert_eq!(clauses, ["ending", TIMEOUT, TIMEOUT, "protocol"]);
        let sig = crate::out::signature;
        assert_eq!(sig(&found[1]), sig(&found[2]));
        assert_eq!(found[2].step.as_deref(), Some("ringing"));
        assert_ne!(sig(&found[1]), sig(&found[3]));
    }

    /// An accepted ending with nothing unasked and no late final has none.
    #[test]
    fn a_passing_line_has_no_finding() {
        assert!(record_findings(&line("ok:answered", json!([]), Value::Null)).is_empty());
        assert!(record_findings(&line("degraded:answered", Value::Null, Value::Null)).is_empty());
    }
}
