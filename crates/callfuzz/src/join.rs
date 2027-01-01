//! The join of a run's `call-outcome.v1` records to what each call was drawn
//! as, by the Call-ID the draw stamped.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::Duration;

use serde_json::{json, Value};

use crate::out::parse_seed;
use crate::stamp::Drawn;

/// What one injected fault may add to a call's final past the bound its draw
/// states: per copy the loss model dropped (its `faults.lost` in the record),
/// and per copy the network held back (`faults.held`). Zero on a clean run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FaultCosts {
    pub lost: Duration,
    pub held: Duration,
}

impl FaultCosts {
    /// What the faults `record` states may add to its final, ms.
    fn of(self, record: &Value) -> i64 {
        let count =
            |k: &str| u32::try_from(record["faults"][k].as_u64().unwrap_or(0)).unwrap_or(u32::MAX);
        let ms = self.lost.saturating_mul(count("lost")) + self.held.saturating_mul(count("held"));
        i64::try_from(ms.as_millis()).unwrap_or(i64::MAX)
    }
}

/// A run's records, each joined to its draw.
#[derive(Debug, Default)]
pub struct Joined {
    /// Every record as `{record, seed, draw, unasked, late_final}`
    /// ([`unasked`], [`late_final`]); `seed` and `draw` are null for a record
    /// whose Call-ID no draw carries. A failed line's findings are
    /// [`crate::out::record_findings`].
    pub lines: Vec<Value>,
    /// The joined lines of the failed records ([`record_passed`]).
    pub failed: Vec<Value>,
    /// The records no draw carries the Call-ID of.
    pub unjoined: Vec<Value>,
    /// The draws no record carries the Call-ID of: calls drawn, never recorded.
    pub undrawn: Vec<Drawn>,
    /// Records by `<shape>/<ending>/<producer_verdict>`.
    pub classes: BTreeMap<String, u64>,
    /// The records judged against the bound their draw states on the
    /// caller's final ([`late_final`]).
    pub bounded: u64,
}

/// Whether `record` ran its call to an ending the call accepts
/// (`producer_verdict` `ok:<branch>`, or `degraded:<branch>` for one with a
/// failed exchange) with no failure in it but those its draw asked for
/// ([`unasked`]), its final inside the bound its
/// draw states, widened by what its faults `costs` ([`late_final`]).
pub fn record_passed(record: &Value, draw: Option<&Drawn>, costs: FaultCosts) -> bool {
    unasked(record, draw).is_empty()
        && record["producer_verdict"]
            .as_str()
            .is_some_and(|v| v.starts_with("ok:") || v.starts_with("degraded:"))
        && late_final(record, draw, costs).is_none()
}

/// The failures of `record` its draw did not ask for: all but the refused
/// in-dialog requests [`Drawn::refusals`] names, each on the requester's
/// side, of its method and code, and of its body when the refusal names one,
/// and but the unanswered ones of [`Drawn::unanswered`], one failure an entry.
pub fn unasked(record: &Value, draw: Option<&Drawn>) -> Vec<Value> {
    let Some(draw) = draw else {
        return record["failures"].as_array().cloned().unwrap_or_default();
    };
    let mut unanswered = draw.unanswered.clone();
    let mut asked = |f: &Value| {
        let text = |k: &str| f[k].as_str();
        let caller = f["leg"].is_null();
        let Some(method) = text("method").filter(|_| text("kind") == Some("dialog_request")) else {
            return false;
        };
        if f["code"].is_null() {
            let left = unanswered.iter().position(|(by, m)| by.is(caller) && *m == method);
            return left.map(|one| unanswered.swap_remove(one)).is_some();
        }
        let body = text("body").and_then(|hex| u64::from_str_radix(hex, 16).ok());
        let code = f["code"].as_u64().and_then(|c| u16::try_from(c).ok());
        code.is_some_and(|code| draw.refuses(caller, method, code, body))
    };
    let failures = record["failures"].as_array().into_iter().flatten();
    failures.filter(|f| !asked(f)).cloned().collect()
}

/// The caller's final, or the instant it stopped waiting for one, past the
/// bound `draw` states ([`Drawn::final_within`]) plus what the faults of
/// `record` cost: `(took_ms, bound_ms)`, both from the INVITE. Only a call
/// the platform answered 100 is judged.
pub fn late_final(record: &Value, draw: Option<&Drawn>, costs: FaultCosts) -> Option<(i64, i64)> {
    let drawn = i64::try_from(draw?.final_within?.as_millis()).ok()?;
    let bound = drawn.saturating_add(costs.of(record));
    let (started, ended) = bounded_setup(record)?;
    let took = ended - started;
    (took > bound).then_some((took, bound))
}

/// The INVITE's and the final's instants of a call the platform answered 100.
fn bounded_setup(record: &Value) -> Option<(i64, i64)> {
    record["trying_at_ms"].as_i64()?;
    Some((record["started_at_ms"].as_i64()?, record["setup_ended_at_ms"].as_i64()?))
}

/// Join `records` to `draws` (by token, as [`crate::drawn`] holds them), each
/// record to the draw whose Call-ID it carries, judged under the fault
/// `costs` of the run.
pub fn join(records: &[Value], draws: &BTreeMap<String, Drawn>, costs: FaultCosts) -> Joined {
    let by_call_id: BTreeMap<&str, &Drawn> =
        draws.values().map(|d| (d.call_id.as_str(), d)).collect();
    let mut recorded = BTreeSet::new();
    let mut joined = Joined::default();
    for r in records {
        let draw = r["call_id"].as_str().and_then(|id| by_call_id.get(id).copied());
        let text = |k: &str| r[k].as_str().unwrap_or("?").to_string();
        let class = format!("{}/{}/{}", text("shape"), text("ending"), text("producer_verdict"));
        *joined.classes.entry(class).or_default() += 1;
        if draw.is_some_and(|d| d.final_within.is_some()) && bounded_setup(r).is_some() {
            joined.bounded += 1;
        }
        let late = late_final(r, draw, costs);
        let line = json!({
            "record": r,
            "seed": draw.map(|d| format!("{:#x}", d.seed)),
            "draw": draw.map(|d| d.desc.clone()),
            "unasked": unasked(r, draw),
            "late_final": late.map(|(took, bound)| json!({"took_ms": took, "bound_ms": bound})),
        });
        match draw {
            Some(d) => {
                recorded.insert(d.call_id.as_str());
            }
            None => joined.unjoined.push(r.clone()),
        }
        if !record_passed(r, draw, costs) {
            joined.failed.push(line.clone());
        }
        joined.lines.push(line);
    }
    joined.undrawn =
        draws.values().filter(|d| !recorded.contains(d.call_id.as_str())).cloned().collect();
    joined
}

impl Joined {
    /// Every record joined to a draw and every draw recorded.
    pub fn complete(&self) -> bool {
        self.unjoined.is_empty() && self.undrawn.is_empty()
    }

    /// The seed of each call drawn, recorded or not, by its Call-ID.
    pub fn seeds(&self) -> HashMap<String, u64> {
        let of_line = |l: &Value| {
            let call_id = l["record"]["call_id"].as_str()?.to_string();
            Some((call_id, parse_seed(l["seed"].as_str()?)?))
        };
        let undrawn = self.undrawn.iter().map(|d| (d.call_id.clone(), d.seed));
        self.lines.iter().filter_map(of_line).chain(undrawn).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stamp::Requester;

    fn draw(seed: u64, call_id: &str) -> Drawn {
        Drawn {
            seed,
            call_id: call_id.into(),
            desc: format!("draw {seed:#x}"),
            refusals: vec![(Requester::Caller, "INVITE", 488, None)],
            unanswered: Vec::new(),
            final_within: None,
        }
    }

    fn record(call_id: &str, ending: &str, verdict: &str) -> Value {
        json!({ "call_id": call_id, "shape": "s", "ending": ending, "failures": [],
                "producer_verdict": verdict })
    }

    /// Two calls replaying one seed join their own draws; a record no draw
    /// carries, and a draw no record carries, are both named.
    #[test]
    fn each_record_joins_the_draw_of_its_call_id() {
        let draws = BTreeMap::from([
            ("t1".to_string(), draw(0xab, "fz-00000000000000ab-0-1@fuzz.invalid")),
            ("t2".to_string(), draw(0xab, "fz-00000000000000ab-1-1@fuzz.invalid")),
            ("t3".to_string(), draw(0xcd, "fz-00000000000000cd-2-1@fuzz.invalid")),
        ]);
        let mut first = record("fz-00000000000000ab-1-1@fuzz.invalid", "answered", "ok:answered");
        first["shape"] = json!("first");
        let records = vec![
            first,
            record("fz-00000000000000ab-0-1@fuzz.invalid", "answered", "ok:answered"),
            record("other@host", "answered", "ok:answered"),
        ];
        let j = join(&records, &draws, FaultCosts::default());
        assert_eq!(j.lines[0]["record"]["shape"], "first");
        assert_eq!(j.lines[0]["seed"], "0xab");
        assert_eq!(j.lines[0]["draw"], "draw 0xab");
        assert_eq!(j.lines[2]["draw"], Value::Null);
        assert_eq!(j.unjoined, vec![records[2].clone()]);
        assert_eq!(j.undrawn, vec![draws["t3"].clone()]);
        assert!(!j.complete());
    }

    /// A record passes only on an accepted ending with no failure: a final
    /// the call does not accept fails it, whatever its ending, and so does a
    /// failure on an accepted one.
    #[test]
    fn a_record_passes_only_on_an_accepted_ending_with_no_failure() {
        let ids = ["fz-0000000000000001-0-1@x", "fz-0000000000000002-1-1@x"];
        let draws = BTreeMap::from([
            ("t1".to_string(), draw(1, ids[0])),
            ("t2".to_string(), draw(2, ids[1])),
        ]);
        let mut audited = record(ids[1], "answered", "ok:answered");
        audited["failures"] = json!([{ "at_ms": 9, "kind": "rfc_audit" }]);
        let records = vec![record(ids[0], "rejected", "status_500"), audited];
        let j = join(&records, &draws, FaultCosts::default());
        assert!(j.complete());
        assert_eq!(j.failed, j.lines);
        assert_eq!(
            j.classes,
            BTreeMap::from([
                ("s/answered/ok:answered".into(), 1),
                ("s/rejected/status_500".into(), 1)
            ])
        );
        let passing = record(ids[0], "abandoned", "ok:abandoned");
        assert!(join(&[passing], &draws, FaultCosts::default()).failed.is_empty());
    }

    /// A line has findings exactly when its record failed: the drawn
    /// refusal is left out of `unasked`, every other failure is in it.
    #[test]
    fn a_line_finds_what_failed_its_record() {
        let id = "fz-0000000000000003-0-1@x";
        let draws = BTreeMap::from([("t".to_string(), draw(3, id))]);
        let with = |verdict: &str, failures: Value| {
            let mut r = record(id, "answered", verdict);
            r["failures"] = failures;
            r
        };
        let asked = json!({ "kind": "dialog_request", "method": "INVITE", "code": 488 });
        let other = json!({ "kind": "dialog_request", "method": "INVITE", "code": 500 });
        let records = [
            with("ok:answered", json!([asked])),
            with("ok:answered", json!([asked, other])),
            with("timeout", json!([])),
        ];
        let j = join(&records, &draws, FaultCosts::default());
        let found: Vec<usize> =
            j.lines.iter().map(|l| crate::out::record_findings(l).len()).collect();
        assert_eq!(found, [0, 1, 1]);
        assert_eq!(j.lines[1]["unasked"], json!([other]));
        assert_eq!(j.failed, j.lines[1..]);
    }

    /// A refused in-dialog request the draw asked for passes; another code,
    /// or a refusal of another method, still fails the record.
    #[test]
    fn a_drawn_refusal_passes_and_no_other() {
        let id = "fz-0000000000000003-0-1@x";
        let d = draw(3, id);
        let refused = |method: &str, code: u16| {
            let mut r = record(id, "answered", "ok:answered");
            r["failures"] =
                json!([{ "at_ms": 9, "kind": "dialog_request", "method": method, "code": code }]);
            r
        };
        assert!(record_passed(&refused("INVITE", 488), Some(&d), FaultCosts::default()));
        let mut on_a_leg = refused("INVITE", 488);
        on_a_leg["failures"][0]["leg"] = json!("bob");
        assert!(
            !record_passed(&on_a_leg, Some(&d), FaultCosts::default()),
            "the drawn refusal meets the caller's request"
        );
        let leg_draw =
            Drawn { refusals: vec![(Requester::Callee, "INVITE", 488, None)], ..d.clone() };
        assert!(
            record_passed(&on_a_leg, Some(&leg_draw), FaultCosts::default()),
            "a callee leg's request meets it"
        );
        assert!(
            !record_passed(&refused("INVITE", 488), Some(&leg_draw), FaultCosts::default()),
            "not the caller's"
        );
        assert!(!record_passed(&refused("INVITE", 500), Some(&d), FaultCosts::default()));
        assert!(!record_passed(&refused("UPDATE", 488), Some(&d), FaultCosts::default()));
        assert!(!record_passed(&refused("INVITE", 488), None, FaultCosts::default()));
    }

    /// A 415 the draw asked for on the caller's INFO of one body passes there
    /// alone: the same 415 to her plain INFO, of another body or none, fails
    /// the record.
    #[test]
    fn a_drawn_refusal_naming_its_request_passes_on_that_request_alone() {
        let id = "fz-0000000000000004-0-1@x";
        let asked = vec![(Requester::Caller, "INFO", 415, Some(0xab))];
        let d = Drawn { refusals: asked, ..draw(4, id) };
        let refused = |body: Option<&str>| {
            let mut r = record(id, "answered", "degraded:answered");
            r["failures"] = json!([{ "at_ms": 9, "kind": "dialog_request", "method": "INFO",
                                     "code": 415 }]);
            if let Some(body) = body {
                r["failures"][0]["body"] = json!(body);
            }
            r
        };
        let passed = |body| record_passed(&refused(body), Some(&d), FaultCosts::default());
        assert!(passed(Some("00000000000000ab")));
        assert!(!passed(Some("00000000000000ac")));
        assert!(!passed(None));
    }

    /// A call whose draw bounds its final fails when the final, or the
    /// instant the caller stopped waiting, comes past the bound from its
    /// INVITE; at the bound it passes. A call the platform never answered 100
    /// is not judged on it, and a draw stating no bound judges none.
    #[test]
    fn a_final_past_the_bound_its_draw_states_fails_the_call() {
        let id = "fz-0000000000000001-0-1@x";
        let bounded =
            Drawn { final_within: Some(std::time::Duration::from_millis(900)), ..draw(1, id) };
        let draws = BTreeMap::from([("t1".to_string(), bounded.clone())]);
        let timed = |trying: Value, ended: i64| {
            let mut r = record(id, "rejected", "ok:rejected");
            r["started_at_ms"] = json!(100);
            r["trying_at_ms"] = trying;
            r["setup_ended_at_ms"] = json!(ended);
            r
        };
        let late = join(&[timed(json!(101), 1001)], &draws, FaultCosts::default());
        assert_eq!(late.failed.len(), 1);
        assert_eq!(late.failed[0]["late_final"], json!({"took_ms": 901, "bound_ms": 900}));
        assert_eq!(late.bounded, 1);
        let at_bound = join(&[timed(json!(101), 1000)], &draws, FaultCosts::default());
        assert!(at_bound.failed.is_empty() && at_bound.bounded == 1);
        let no_trying = join(&[timed(Value::Null, 5000)], &draws, FaultCosts::default());
        assert!(no_trying.failed.is_empty() && no_trying.bounded == 0);
        let unbounded = BTreeMap::from([("t1".to_string(), draw(1, id))]);
        let free = join(&[timed(json!(101), 5000)], &unbounded, FaultCosts::default());
        assert!(free.failed.is_empty() && free.bounded == 0);
    }

    /// Each fault a record states widens its bound by its cost: a final 901
    /// ms after a 900 ms bound passes with one held copy at 1 ms a hold, and
    /// fails past the 2 lost copies a 1000 ms loss costs allow.
    #[test]
    fn the_faults_a_record_states_widen_its_bound_by_their_cost() {
        let id = "fz-0000000000000001-0-1@x";
        let bounded =
            Drawn { final_within: Some(std::time::Duration::from_millis(900)), ..draw(1, id) };
        let draws = BTreeMap::from([("t1".to_string(), bounded)]);
        let faulted = |ended: i64, lost: u64, held: u64| {
            let mut r = record(id, "rejected", "ok:rejected");
            r["started_at_ms"] = json!(100);
            r["trying_at_ms"] = json!(101);
            r["setup_ended_at_ms"] = json!(ended);
            r["faults"] = json!({"lost": lost, "held": held});
            r
        };
        let ms = std::time::Duration::from_millis;
        let costs = FaultCosts { lost: ms(1000), held: ms(1) };
        assert!(join(&[faulted(1001, 0, 1)], &draws, costs).failed.is_empty());
        assert!(join(&[faulted(3000, 2, 0)], &draws, costs).failed.is_empty());
        let late = join(&[faulted(3001, 2, 0)], &draws, costs);
        assert_eq!(late.failed[0]["late_final"], json!({"took_ms": 2901, "bound_ms": 2900}));
        assert_eq!(join(&[faulted(1001, 0, 1)], &draws, FaultCosts::default()).failed.len(), 1);
    }
}
