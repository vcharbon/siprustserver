//! A failed call-outcome record as its findings: one mapping whatever lane
//! judged the record, so one failure mode signs alike on every lane.

use serde_json::Value;

use super::finding::Finding;

/// The check of a call's outcome record: an ending its call accepts, no
/// failure its draw did not ask for, the final inside its bound.
pub const OUTCOME: &str = "outcome";

/// The findings of a joined line (`{record, seed, draw, unasked,
/// late_final}`, [`crate::join()`]): its ending when the call does not accept
/// it (`producer_verdict` neither `ok:` nor `degraded:`), each failure of
/// `unasked`, and its `late_final`. A passing line has none.
pub fn record_findings(line: &Value) -> Vec<Finding> {
    let record = &line["record"];
    let text = |v: &Value| v.as_str().map(str::to_string);
    let call = Finding {
        check: OUTCOME.into(),
        shape: text(&record["shape"]),
        phase: text(&record["phase_reached"]),
        seed: text(&line["seed"]),
        call_id: text(&record["call_id"]),
        draw: text(&line["draw"]),
        ..Finding::default()
    };
    let mut out = Vec::new();
    let verdict = record["producer_verdict"].as_str().unwrap_or_default();
    if !(verdict.starts_with("ok:") || verdict.starts_with("degraded:")) {
        let fields = ["ending", "final_code", "reason"].map(|k| scalar(&record[k]));
        out.push(Finding {
            clause: "ending".into(),
            rule: Some(verdict.to_string()),
            expected: Some("an ok: or degraded: ending".into()),
            observed: Some(fields.into_iter().flatten().collect::<Vec<_>>().join(" ")),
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
            ..call
        });
    }
    out
}

/// One `failures` entry of the record: its kind the clause; its rule, or
/// the method and code of a refused in-dialog request, the rule; its leg
/// and step the step.
fn failure(f: &Value, call: &Finding) -> Finding {
    let method_code = match (f["method"].as_str(), scalar(&f["code"])) {
        (Some(method), Some(code)) => Some(format!("{method} {code}")),
        (Some(method), None) => Some(method.to_string()),
        (None, code) => code,
    };
    let step: Vec<&str> = [&f["leg"], &f["step"]].into_iter().filter_map(Value::as_str).collect();
    Finding {
        clause: f["kind"].as_str().unwrap_or("failure").to_string(),
        rule: f["rule"].as_str().map(str::to_string).or(method_code),
        step: (!step.is_empty()).then(|| step.join(":")),
        observed: f["detail"].as_str().map(str::to_string),
        ..call.clone()
    }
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

    /// An accepted ending with nothing unasked and no late final has none.
    #[test]
    fn a_passing_line_has_no_finding() {
        assert!(record_findings(&line("ok:answered", json!([]), Value::Null)).is_empty());
        assert!(record_findings(&line("degraded:answered", Value::Null, Value::Null)).is_empty());
    }
}
