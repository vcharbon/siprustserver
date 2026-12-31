//! A placed call's `call-outcome.v1` record: the caller's facts from the wire
//! ([`WireFacts`]), the messages each side crossed, and the failures
//! loadgen's own result adds, never a judgement. The result class rides in
//! `producer_verdict` and its case in `producer_case` only.

use serde_json::{json, Map, Value};

use crate::class::{CallOutcome, ResultClass};
use crate::mux::{ArrowKey, ArrowStat, SUT_LANE};
use crate::outcome::wire::{LegFacts, LegRequest, WireFacts, WireFailure};
use scenario_harness::StepError;

/// The record schema this module writes.
pub const SCHEMA: &str = "call-outcome.v1";

/// Who wrote a record and for which run, stream and shape.
#[derive(Debug, Clone)]
pub struct RecordMeta<'a> {
    pub run: &'a str,
    pub source: &'a str,
    pub stream: &'a str,
    pub shape: &'a str,
}

/// What loadgen states of a call beside its wire facts: the case of its
/// class ([`CallOutcome::case`], empty for none) and the messages its sides
/// crossed ([`crate::mux::CallTally::snapshot`]), the RFC findings of a
/// failed call's audit, which explain its failure and never change its class,
/// and the acts its parties drew and never sent
/// ([`scenario_harness::actor::UNSENT`]).
#[derive(Debug, Clone, Copy, Default)]
pub struct Produced<'a> {
    pub case: &'a str,
    pub messages: &'a [(ArrowKey, ArrowStat)],
    pub beside: &'a [sip_net_testkit::RfcFinding],
    pub unsent: &'a [String],
}

/// The `rule` of a step of an answered call that waited in vain.
pub const STEP_TIMEOUT: &str = "step-timeout";

/// The `rule` of an answered call that failed with its dialog unreleased.
pub const NEVER_RELEASED: &str = "never-released";

/// The bound on a failure's `detail` text, in bytes.
const DETAIL_MAX: usize = 160;

/// What ends a `detail` cut at its bound.
const CUT: &str = " ...";

/// `detail` within [`DETAIL_MAX`]: one over it ends at its last whole word
/// that fits, then [`CUT`].
fn bounded(mut detail: String) -> String {
    if detail.len() > DETAIL_MAX {
        let room = DETAIL_MAX - CUT.len();
        let fits = (0..=room).rev().find(|&i| detail.is_char_boundary(i)).unwrap_or(0);
        let word = match detail[fits..].starts_with(char::is_whitespace) {
            true => fits,
            false => detail[..fits].rfind(char::is_whitespace).unwrap_or(fits),
        };
        detail.truncate(word);
        detail.truncate(detail.trim_end().len());
        detail.push_str(CUT);
    }
    detail
}

/// One `failures` entry: `method`, `code`, `leg`, `rule`, `step` and
/// `detail` null until stated; `wire_at_ms` there where an RFC check finding
/// names the message at fault, its instant ([`audit_failures`]).
fn failure(at_ms: i64, kind: &str, detail: Option<String>) -> Value {
    let detail = detail.map(bounded);
    json!({
        "at_ms": at_ms,
        "kind": kind,
        "method": null,
        "code": null,
        "leg": null,
        "rule": null,
        "step": null,
        "detail": detail,
    })
}

/// How loadgen's own result stopped or marked the call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stop {
    /// It ran its shape to an accepted branch; a post-call oracle's vote (RFC
    /// audit, case checks) is a failure of the record, never a stop.
    Ok,
    /// A wait passed with nothing.
    Timeout,
    Transport,
    /// An unexpected or malformed message stopped the call.
    Protocol,
    /// A step drew a final other than it expected; the wire states it.
    WrongStatus,
    /// The generator itself failed.
    Generator,
}

fn stop_of(outcome: &CallOutcome) -> Stop {
    match outcome {
        CallOutcome::Ok { .. }
        | CallOutcome::Degraded { .. }
        | CallOutcome::RfcAuditFail(_)
        | CallOutcome::CheckFail(_) => Stop::Ok,
        CallOutcome::Panic(_) | CallOutcome::Rejected(_) => Stop::Generator,
        CallOutcome::Step { cause, .. } => match cause {
            StepError::Timeout { .. } | StepError::QueueClosed { .. } => Stop::Timeout,
            StepError::Transport { .. } => Stop::Transport,
            // A final other than the step expected: the wire states it.
            StepError::WrongStatus { .. } => Stop::WrongStatus,
            _ => Stop::Protocol,
        },
    }
}

/// The failures loadgen's result adds to the wire's, at `at_ms`.
fn result_failures(outcome: &CallOutcome, at_ms: i64, stop: Stop) -> Vec<Value> {
    match outcome {
        CallOutcome::Panic(p) => {
            let mut v = failure(at_ms, "generator", Some(format!("panic: {}", p.message)));
            v["rule"] = json!(p.site);
            vec![v]
        }
        CallOutcome::RfcAuditFail(findings) => audit_failures(findings, at_ms, ""),
        CallOutcome::CheckFail(failed) => failed
            .iter()
            .take(8)
            .map(|c| {
                let mut v = failure(at_ms, "protocol", Some(format!("check {} {}", c.on, c.field)));
                v["rule"] = json!(format!("{}.{}", c.on, c.field));
                v
            })
            .collect(),
        CallOutcome::Step { at, cause } => {
            let kind = match stop {
                Stop::Transport => "transport",
                Stop::Protocol => "protocol",
                _ => return Vec::new(),
            };
            vec![step_failure(at_ms, kind, Some(format!("{cause} (at {at})")), outcome)]
        }
        _ => Vec::new(),
    }
}

/// At most 8 RFC findings as `protocol` failures naming their rule, each
/// detail led by `lead`, each seen at `at_ms`, the audit's instant.
fn audit_failures(findings: &[sip_net_testkit::RfcFinding], at_ms: i64, lead: &str) -> Vec<Value> {
    findings
        .iter()
        .take(8)
        .map(|f| {
            let charged = f.charged.as_deref().unwrap_or("?");
            let detail =
                format!("{lead}{} charged={charged} lane={} :: {}", f.rule, f.lane, f.detail);
            let mut v = failure(at_ms, "protocol", Some(detail));
            v["rule"] = json!(f.rule);
            if let Some(at) = f.at_ms {
                v["wire_at_ms"] = json!(at);
            }
            v
        })
        .collect()
}

/// A failure of the step `outcome` failed at: the step, the code a wrong
/// status drew, the method a wrong method was.
fn step_failure(at_ms: i64, kind: &str, detail: Option<String>, outcome: &CallOutcome) -> Value {
    let mut v = failure(at_ms, kind, detail);
    if let CallOutcome::Step { at, cause } = outcome {
        v["step"] = json!(at.to_string());
        match cause {
            StepError::WrongStatus { got, .. } => v["code"] = json!(got),
            StepError::WrongMethod { got, .. } => v["method"] = json!(got),
            _ => {}
        }
    }
    v
}

/// The record of a placed call loadgen stopped waiting on at `stopped_at_ms`
/// with `outcome`; `None` for a call never placed (refused before any
/// datagram, or no INVITE sent).
pub fn build(
    meta: &RecordMeta<'_>,
    wire: &WireFacts,
    outcome: &CallOutcome,
    stopped_at_ms: i64,
    produced: &Produced<'_>,
) -> Option<Value> {
    let (Some(call_id), Some(started)) = (wire.call_id.as_deref(), wire.started_at_ms) else {
        return None;
    };
    if matches!(outcome, CallOutcome::Rejected(_)) {
        return None;
    }
    let stop = stop_of(outcome);
    let ended_at_ms = ended_at(wire, stop, stopped_at_ms);
    let mut failures = dialog_failures(wire, ended_at_ms);
    failures.extend(result_failures(outcome, ended_at_ms, stop));
    let mut setup_ended = wire.setup_ended_at_ms;
    let (ending, reason, phase) = if wire.answered_at_ms.is_none() {
        let (ending, reason) = ending_before_answer(wire, stop);
        if ending == "timeout" {
            // No final by the time the caller stopped waiting.
            setup_ended = Some(ended_at_ms);
        }
        let phase = if wire.first_provisional_at_ms.is_some() { "provisional" } else { "invited" };
        (ending, Some(reason), phase)
    } else {
        let (ending, released) = ending_after_answer(wire, stop);
        // A step of the answered call that waited in vain: the call did not
        // run as its shape says, whatever its teardown drew. An in-dialog
        // request left unanswered already states why.
        if let (Stop::Timeout, CallOutcome::Step { at, cause }, true) =
            (stop, outcome, failures.is_empty())
        {
            let detail = format!("step {at} timed out: {cause}");
            let mut v = step_failure(ended_at_ms, "protocol", Some(detail), outcome);
            v["rule"] = json!(STEP_TIMEOUT);
            failures.push(v);
        }
        if ending == "failed" && matches!(stop, Stop::Timeout | Stop::WrongStatus) {
            let never = Some("never released".into());
            let mut v = step_failure(ended_at_ms, "protocol", never, outcome);
            v["rule"] = json!(NEVER_RELEASED);
            failures.push(v);
        }
        (ending, None, if released { "released" } else { "answered" })
    };
    failures.extend(audit_failures(produced.beside, ended_at_ms, "audit of the failed call: "));
    date_within(&mut failures, ended_at_ms);
    let verdict = match outcome {
        CallOutcome::Ok { branch } => format!("ok:{branch}"),
        CallOutcome::Degraded { branch, .. } => format!("degraded:{branch}"),
        other => ResultClass::from(other).label(),
    };
    let case = Some(produced.case).filter(|c| !c.is_empty());
    Some(json!({
        "schema": SCHEMA,
        "run": meta.run,
        "source": meta.source,
        "stream": meta.stream,
        "shape": meta.shape,
        "call_id": call_id,
        "started_at_ms": started,
        "first_provisional_at_ms": wire.first_provisional_at_ms,
        "trying_at_ms": wire.trying_at_ms,
        "setup_ended_at_ms": setup_ended,
        "answered_at_ms": wire.answered_at_ms,
        "ended_at_ms": ended_at_ms,
        "phase_reached": phase,
        "early_media": wire.early_media,
        "final_code": wire.final_code,
        "final_source": final_source(wire),
        "reason": reason,
        "retry_after_s": wire.final_retry_after_s,
        "ending": ending,
        "failures": failures,
        "received": wire.received.iter().map(received).collect::<Vec<_>>(),
        "legs": legs(wire),
        "messages": messages(produced.messages),
        "faults": {"lost": wire.lost_copies, "held": wire.held_copies},
        "unsent": produced.unsent,
        "producer_verdict": verdict,
        "producer_case": case,
    }))
}

/// Who sent the INVITE's final: the callee leg whose own INVITE final of that
/// code the SUT relayed ([`final_leg`]), else `null`, the SUT's own; with
/// the final's Server and User-Agent. `null` without a final.
fn final_source(wire: &WireFacts) -> Value {
    if wire.final_code.is_none() {
        return Value::Null;
    }
    json!({
        "leg": final_leg(wire),
        "server": wire.final_server,
        "user_agent": wire.final_user_agent,
    })
}

/// The callee leg whose own INVITE final the SUT relayed as the caller's:
/// of the legs that sent a final of that code before the caller's arrived,
/// the latest to send it. `None`: the SUT authored it.
pub fn final_leg(wire: &WireFacts) -> Option<&str> {
    let (code, setup_ended) = (wire.final_code?, wire.setup_ended_at_ms?);
    let before = |l: &&LegFacts| {
        l.final_code == Some(code) && l.final_at_ms.is_some_and(|at| at <= setup_ended)
    };
    wire.legs.iter().filter(before).max_by_key(|l| l.final_at_ms).map(|l| l.role.as_str())
}

/// The messages each side crossed up to the record's write, by side (the
/// caller's lane, each leg's role) and ladder label (`INVITE`,
/// `200 (INVITE)`): the distinct messages it sent and the copies it re-sent,
/// the distinct messages it received and the copies it received again.
/// Bounded by the call's arrow cap.
fn messages(arrows: &[(ArrowKey, ArrowStat)]) -> Value {
    let mut sides: Map<String, Value> = Map::new();
    for (key, stat) in arrows {
        let (side, sent) = match &*key.from {
            SUT_LANE => (&key.to, false),
            _ => (&key.from, true),
        };
        let labels = sides.entry(side.to_string()).or_insert_with(|| json!({}));
        let row = labels
            .as_object_mut()
            .expect("a side's messages are an object")
            .entry(key.label.to_string())
            .or_insert_with(|| json!({ "sent": 0, "resent": 0, "received": 0, "duplicates": 0 }));
        let add = |row: &mut Value, field: &str, n: u64| {
            row[field] = json!(row[field].as_u64().unwrap_or(0) + n);
        };
        if sent {
            add(row, "sent", stat.count);
            add(row, "resent", stat.resent);
        } else {
            add(row, "received", stat.count);
            add(row, "duplicates", stat.duplicates);
        }
    }
    Value::Object(sides)
}

/// `outcome`, an accepted ending, as `wire`'s facts state its in-dialog
/// exchanges: [`CallOutcome::Degraded`] when a request of a side was
/// answered non-2xx, or is still unanswered (the BYE aside), else unchanged.
/// A refusal of a code another side of the call sent to that method is that
/// side's own UA's, relayed by the SUT: it degrades nothing. Any other
/// outcome is returned unchanged.
pub fn degraded(outcome: CallOutcome, wire: &WireFacts) -> CallOutcome {
    let CallOutcome::Ok { branch } = outcome else { return outcome };
    let sent_elsewhere = |side: Option<&str>, f: &WireFailure| {
        let Some(code) = f.code else { return false };
        let sent =
            |finals: &[(String, u16)]| finals.iter().any(|(m, c)| *m == f.method && *c == code);
        (side.is_some() && sent(&wire.sent_finals))
            || wire.legs.iter().any(|l| Some(l.role.as_str()) != side && sent(&l.sent_finals))
    };
    let mut failed = Vec::new();
    let mut note = |side: Option<&str>, f: &WireFailure| {
        if !sent_elsewhere(side, f) {
            let code = f.code.map_or("unanswered".to_string(), |c| c.to_string());
            failed.push(format!("{}.{}.{code}", side.unwrap_or("caller"), f.method));
        }
    };
    for f in wire.failures.iter().chain(&wire.unanswered()) {
        note(None, f);
    }
    for leg in &wire.legs {
        for f in leg.failures.iter().chain(&leg.unanswered()) {
            note(Some(&leg.role), f);
        }
    }
    match failed.is_empty() {
        true => CallOutcome::Ok { branch },
        false => CallOutcome::Degraded { branch, failed },
    }
}

/// The caller's failed in-dialog requests, then each callee leg's own (naming
/// the leg): each one answered non-2xx, then each one (the BYE aside) still
/// unanswered when the call ended.
fn dialog_failures(wire: &WireFacts, ended_at_ms: i64) -> Vec<Value> {
    let mut out = request_failures(&wire.failures, &wire.unanswered(), ended_at_ms);
    for leg in &wire.legs {
        let mut own = request_failures(&leg.failures, &leg.unanswered(), ended_at_ms);
        for v in &mut own {
            v["leg"] = json!(leg.role);
        }
        out.extend(own);
    }
    out
}

/// Each request answered non-2xx, then each one still unanswered at `ended_at_ms`.
fn request_failures(
    answered: &[WireFailure],
    unanswered: &[WireFailure],
    ended_at_ms: i64,
) -> Vec<Value> {
    let answered = answered.iter().map(|f| (f, f.at_ms));
    let left = unanswered.iter().map(|f| (f, ended_at_ms));
    answered
        .chain(left)
        .map(|(f, at_ms)| {
            let mut v = failure(at_ms, "dialog_request", None);
            v["method"] = json!(f.method);
            v["code"] = json!(f.code);
            if let Some(body) = f.body {
                v["body"] = json!(format!("{body:016x}"));
            }
            v
        })
        .collect()
}

/// A call never answered: its final names the ending (`abandoned` for the
/// 487 to the caller's own CANCEL), else how loadgen stopped waiting. The
/// reason is the final's cause key, else its code, else the stop.
fn ending_before_answer(wire: &WireFacts, stop: Stop) -> (&'static str, String) {
    if let Some(code) = wire.final_code {
        let reason = wire.final_cause.clone().unwrap_or_else(|| code.to_string());
        let ending = if code == 487 && wire.cancelled { "abandoned" } else { "rejected" };
        return (ending, reason);
    }
    match stop {
        Stop::Transport => ("failed", "transport".into()),
        Stop::Protocol | Stop::Generator => ("failed", "protocol".into()),
        Stop::Ok | Stop::Timeout | Stop::WrongStatus => ("timeout", "timeout".into()),
    }
}

/// When the call ended: at the first BYE its caller received when that BYE
/// cut an answered call loadgen still waited on (the `cut` of
/// [`ending_after_answer`]); else when loadgen stopped waiting.
fn ended_at(wire: &WireFacts, stop: Stop, stopped_at_ms: i64) -> i64 {
    match (wire.answered_at_ms, wire.bye_received_at_ms, stop) {
        (Some(_), Some(bye), Stop::Timeout | Stop::WrongStatus) => bye.min(stopped_at_ms),
        _ => stopped_at_ms,
    }
}

/// Dates every failure past `ended_at_ms` at it: no failure outlives the
/// record's end, a cut call's at the BYE that cut it.
fn date_within(failures: &mut [Value], ended_at_ms: i64) {
    for f in failures {
        if f["at_ms"].as_i64().is_some_and(|at| at > ended_at_ms) {
            f["at_ms"] = json!(ended_at_ms);
        }
    }
}

/// An answered call's ending and whether it reached `released` (a BYE of the
/// call drew a 2xx either way). A generator, protocol or transport stop is
/// `failed` whatever the teardown drew; a call ended on an accepted branch is
/// `answered`; otherwise a 481 or a BYE the caller did not wait for is `cut`,
/// the call's BYE without a final `stranded`, a dialog the call or the
/// generator's teardown released `answered`.
fn ending_after_answer(wire: &WireFacts, stop: Stop) -> (&'static str, bool) {
    let released = matches!(wire.bye, Some(Some(c)) if c < 300)
        || matches!(wire.bye_received, Some(Some(c)) if c < 300);
    let ending = match stop {
        Stop::Generator | Stop::Transport | Stop::Protocol => "failed",
        Stop::Ok => "answered",
        Stop::Timeout | Stop::WrongStatus if wire.saw_481 || wire.bye_received.is_some() => "cut",
        Stop::Timeout | Stop::WrongStatus if wire.bye == Some(None) => "stranded",
        Stop::Timeout | Stop::WrongStatus if released || wire.teardown_released => "answered",
        Stop::Timeout | Stop::WrongStatus => "failed",
    };
    (ending, released || ending == "answered")
}

/// Each callee leg's ending, from the final it sent before the verdict.
fn legs(wire: &WireFacts) -> Vec<Value> {
    wire.legs
        .iter()
        .map(|l| {
            let ending = match l.final_code {
                Some(c) if c < 300 => "answered",
                Some(487) if l.cancelled => "abandoned",
                Some(_) => "rejected",
                None => "timeout",
            };
            let headers: serde_json::Map<String, Value> =
                l.headers.iter().map(|(n, v)| (n.clone(), json!(v))).collect();
            json!({
                "role": l.role,
                "call_id": l.call_id,
                "headers": headers,
                "ending": ending,
                "final_code": l.final_code,
                "early_media": l.early_media,
                "received": l.received.iter().map(received).collect::<Vec<_>>(),
            })
        })
        .collect()
}

/// One in-dialog request a leg received, its body in hex.
fn received(r: &LegRequest) -> Value {
    let mut v = json!({ "at_ms": r.at_ms, "method": r.method });
    if let Some(state) = &r.subscription_state {
        v["subscription_state"] = json!(state);
    }
    if !r.body.is_empty() {
        v["body_hex"] = json!(r.body.iter().map(|b| format!("{b:02x}")).collect::<String>());
    }
    v
}

#[cfg(test)]
#[path = "record_tests.rs"]
mod tests;
