use scenario_harness::actor::FailedAt;
use serde_json::json;

use super::*;
use crate::outcome::wire::{Awaiting, LegFacts, LegRequest, WireFailure};

/// A `method` request first sent at `sent_at`, awaiting its final.
fn awaiting(method: &str, sent_at: i64) -> Awaiting {
    Awaiting { method: method.into(), sent_at, placed: 0, setup_refused: false }
}

const META: RecordMeta<'static> =
    RecordMeta { run: "r1", source: "loadgen", stream: "main", shape: "basic_call" };

fn placed() -> WireFacts {
    WireFacts {
        call_id: Some("c1".into()),
        started_at_ms: Some(1_000),
        first_provisional_at_ms: Some(1_010),
        ..WireFacts::default()
    }
}

fn answered() -> WireFacts {
    WireFacts {
        setup_ended_at_ms: Some(1_500),
        answered_at_ms: Some(1_500),
        final_code: Some(200),
        ..placed()
    }
}

fn rejected(code: u16, cause: Option<&str>) -> WireFacts {
    WireFacts {
        setup_ended_at_ms: Some(1_200),
        final_code: Some(code),
        final_cause: cause.map(str::to_string),
        ..placed()
    }
}

fn ok() -> CallOutcome {
    CallOutcome::Ok { branch: "answered" }
}

fn step(cause: StepError) -> CallOutcome {
    CallOutcome::Step { at: FailedAt::at_barrier("established"), cause }
}

fn timeout() -> CallOutcome {
    step(StepError::timeout("alice", None, "a datagram"))
}

fn record(wire: &WireFacts, outcome: &CallOutcome) -> Value {
    build(&META, wire, outcome, 9_000).expect("a placed call has a record")
}

/// An answered call torn down by its BYE: `answered`, released, no reason.
#[test]
#[ignore = "slow lane: loadgen"]
fn an_answered_call_reads_answered_and_released() {
    let wire = WireFacts { bye: Some(Some(200)), ..answered() };
    let r = record(&wire, &ok());
    assert_eq!(r["schema"], "call-outcome.v1");
    assert_eq!(
        (r["ending"].clone(), r["phase_reached"].clone()),
        (json!("answered"), json!("released"))
    );
    assert_eq!((r["final_code"].clone(), r["reason"].clone()), (json!(200), Value::Null));
    assert_eq!(r["producer_verdict"], "ok:answered");
    assert_eq!(
        (r["run"].clone(), r["stream"].clone(), r["shape"].clone()),
        (json!("r1"), json!("main"), json!("basic_call"))
    );
    assert_eq!(r["first_provisional_at_ms"], 1_010);
    assert_eq!(r["ended_at_ms"], 9_000);
}

/// A non-2xx final is `rejected` whatever loadgen made of it: the reason is
/// the Reason header's cause key, else the code; a CANCELed call's 487 is
/// `abandoned`.
#[test]
#[ignore = "slow lane: loadgen"]
fn a_non_2xx_final_is_rejected_or_abandoned() {
    let r = record(&rejected(486, None), &ok());
    assert_eq!((r["ending"].clone(), r["reason"].clone()), (json!("rejected"), json!("486")));
    let wrong = step(StepError::WrongStatus {
        who: "alice".into(),
        expected: 200,
        got: 503,
        reason: "x".into(),
    });
    let r = record(&rejected(503, Some("sip;cause=503")), &wrong);
    assert_eq!(
        (r["ending"].clone(), r["reason"].clone()),
        (json!("rejected"), json!("sip;cause=503"))
    );
    assert_eq!(r["producer_verdict"], "status_503");
    assert_eq!(r["phase_reached"], "provisional");
    let r = record(&WireFacts { cancelled: true, ..rejected(487, None) }, &ok());
    assert_eq!((r["ending"].clone(), r["reason"].clone()), (json!("abandoned"), json!("487")));
    let r = record(&WireFacts { cancelled: true, ..rejected(487, Some("q.850;cause=16")) }, &ok());
    assert_eq!(r["reason"], "q.850;cause=16", "abandoned reads the Reason like any final");
}

/// No final: a wait that passed is `timeout` at the record's end; a transport
/// error `failed`/`transport`; a panic `failed` with a generator failure.
#[test]
#[ignore = "slow lane: loadgen"]
fn without_a_final_the_result_names_the_ending() {
    let r = record(&placed(), &timeout());
    assert_eq!((r["ending"].clone(), r["reason"].clone()), (json!("timeout"), json!("timeout")));
    assert_eq!(r["setup_ended_at_ms"], 9_000);
    assert_eq!(r["final_code"], Value::Null);
    let r = record(
        &placed(),
        &step(StepError::Transport { who: "alice".into(), detail: "refused".into() }),
    );
    assert_eq!((r["ending"].clone(), r["reason"].clone()), (json!("failed"), json!("transport")));
    assert_eq!(r["failures"][0]["kind"], "transport");
    let r = record(&placed(), &CallOutcome::Panic("boom".into()));
    assert_eq!(r["ending"], "failed");
    assert_eq!(r["failures"][0]["kind"], "generator");
    assert_eq!(r["producer_verdict"], "panic");
}

/// After answer: a 481 cuts the call, a BYE with no final strands it, and an
/// in-dialog request's non-2xx final is a `dialog_request` failure.
#[test]
#[ignore = "slow lane: loadgen"]
fn after_answer_the_dialog_facts_name_the_ending() {
    let failed =
        WireFailure { at_ms: 2_000, method: "INVITE".into(), code: Some(481), placed: None };
    let cut =
        WireFacts { saw_481: true, failures: vec![failed], bye: Some(Some(200)), ..answered() };
    let wrong = step(StepError::WrongStatus {
        who: "alice".into(),
        expected: 200,
        got: 481,
        reason: "x".into(),
    });
    let r = record(&cut, &wrong);
    assert_eq!(r["ending"], "cut");
    assert_eq!(
        r["failures"][0],
        json!({ "at_ms": 2_000, "kind": "dialog_request", "method": "INVITE", "code": 481 })
    );
    let r = record(&WireFacts { bye: Some(None), ..answered() }, &timeout());
    assert_eq!(
        (r["ending"].clone(), r["phase_reached"].clone()),
        (json!("stranded"), json!("answered"))
    );
    let r = record(&WireFacts { bye_received: Some(Some(200)), ..answered() }, &timeout());
    assert_eq!(r["ending"], "cut", "a BYE the caller did not wait for");
}

/// An RFC audit vote on a call the callee released is a protocol anomaly of an
/// answered call, never a cut; its detail leads with the rule id, then names
/// the charged party (`?` when none), the lane and the finding.
#[test]
#[ignore = "slow lane: loadgen"]
fn an_audit_vote_on_a_released_call_is_no_cut() {
    let finding = sip_net_testkit::RfcFinding {
        rule: "mid-dialog-route".into(),
        lane: "10.0.0.1:5060".into(),
        detail: "in-dialog BYE omits Route header".into(),
        advisory: false,
        offending: None,
        charged: None,
        counterpart: None,
    };
    let r = record(
        &WireFacts { bye_received: Some(Some(200)), ..answered() },
        &CallOutcome::RfcAuditFail(vec![finding]),
    );
    assert_eq!(r["ending"], "answered");
    assert_eq!(
        r["failures"][0]["detail"],
        "mid-dialog-route charged=? lane=10.0.0.1:5060 :: in-dialog BYE omits Route header"
    );
}

/// A step of an answered call that waited in vain is a failure, even when the
/// generator's teardown released the dialog: the call did not run as its shape
/// says, so the record never reads as a clean answered call.
#[test]
#[ignore = "slow lane: loadgen"]
fn a_step_timeout_after_answer_is_a_failure_whatever_the_teardown() {
    let released = WireFacts { teardown_released: true, ..answered() };
    let closed = step(StepError::QueueClosed { who: "alice".into() });
    for outcome in [timeout(), closed] {
        let r = record(&released, &outcome);
        assert_eq!(r["ending"], "answered");
        assert_eq!(
            r["failures"],
            json!([{ "at_ms": 9_000, "kind": "protocol", "detail": "step established timed out" }])
        );
    }
    assert_eq!(
        record(&WireFacts { bye: Some(Some(200)), ..answered() }, &ok())["failures"],
        json!([])
    );
}

/// Each callee leg reads its own ending.
#[test]
#[ignore = "slow lane: loadgen"]
fn each_leg_reads_its_ending() {
    let legs = vec![
        LegFacts { role: "primary".into(), final_code: Some(486), ..LegFacts::default() },
        LegFacts {
            role: "alt".into(),
            final_code: Some(200),
            early_media: true,
            ..LegFacts::default()
        },
        LegFacts {
            role: "late".into(),
            final_code: Some(487),
            cancelled: true,
            ..LegFacts::default()
        },
        LegFacts { role: "mute".into(), ..LegFacts::default() },
    ];
    let r = record(&WireFacts { legs, bye: Some(Some(200)), ..answered() }, &ok());
    let endings: Vec<&str> =
        r["legs"].as_array().unwrap().iter().map(|l| l["ending"].as_str().unwrap()).collect();
    assert_eq!(endings, ["rejected", "answered", "abandoned", "timeout"]);
    assert_eq!(r["legs"][1]["early_media"], true);
}

/// A leg's received in-dialog requests ride its record, the body in hex; a
/// leg that received none carries no list.
#[test]
#[ignore = "slow lane: loadgen"]
fn a_leg_record_states_its_received_requests() {
    let notify = LegRequest {
        at_ms: 7,
        method: "NOTIFY".into(),
        cseq: 2,
        subscription_state: Some("terminated".into()),
        body: b"SIP/2.0 503".to_vec(),
    };
    let legs = vec![
        LegFacts {
            role: "callee".into(),
            final_code: Some(200),
            received: vec![notify],
            ..LegFacts::default()
        },
        LegFacts { role: "other".into(), final_code: Some(200), ..LegFacts::default() },
    ];
    let r = record(&WireFacts { legs, bye: Some(Some(200)), ..answered() }, &ok());
    assert_eq!(
        r["legs"][0]["received"],
        serde_json::json!([{
            "at_ms": 7,
            "method": "NOTIFY",
            "subscription_state": "terminated",
            "body_hex": "5349502f322e3020353033",
        }])
    );
    assert!(r["legs"][1].get("received").is_none());
}

/// A call refused before any datagram, or one that sent no INVITE, has no
/// record.
#[test]
#[ignore = "slow lane: loadgen"]
fn a_call_never_placed_has_no_record() {
    assert!(build(&META, &placed(), &CallOutcome::Rejected("key_in_flight"), 1).is_none());
    assert!(build(&META, &WireFacts::default(), &CallOutcome::Panic("p".into()), 1).is_none());
}

/// Every in-dialog request (the BYE aside) left without a final when the call
/// ended is a `dialog_request` failure with its method and no code.
#[test]
#[ignore = "slow lane: loadgen"]
fn an_unanswered_in_dialog_request_is_a_failure_without_a_code() {
    let mut wire = WireFacts { bye: Some(Some(200)), ..answered() };
    wire.pending.insert((String::new(), 2, "INVITE".into()), awaiting("INVITE", 3_000));
    wire.pending.insert((String::new(), 3, "BYE".into()), awaiting("BYE", 3_500));
    let r = record(&wire, &timeout());
    assert_eq!(
        r["failures"],
        json!([{ "at_ms": 9_000, "kind": "dialog_request", "method": "INVITE" }])
    );
}

/// After answer, `stranded` is a BYE without a final and nothing else: a
/// released dialog after a timed-out request is `answered`, one never
/// released `failed`.
#[test]
#[ignore = "slow lane: loadgen"]
fn stranded_is_only_a_bye_without_a_final() {
    let r = record(&WireFacts { bye: Some(None), ..answered() }, &timeout());
    assert_eq!(r["ending"], "stranded");
    let r = record(&WireFacts { bye: Some(Some(200)), ..answered() }, &timeout());
    assert_eq!(
        (r["ending"].clone(), r["phase_reached"].clone()),
        (json!("answered"), json!("released"))
    );
    let r = record(&answered(), &timeout());
    assert_eq!(r["ending"], "failed");
}

/// A protocol or transport stop after answer is `failed`, even when the
/// teardown's BYE drew its 200; an accepted branch is `answered` even with a
/// 481 (a crossing BYE).
#[test]
#[ignore = "slow lane: loadgen"]
fn a_protocol_stop_after_answer_is_failed_whatever_the_teardown() {
    let released = WireFacts { bye: Some(Some(200)), ..answered() };
    let unexpected = step(StepError::UnexpectedKind { who: "alice".into(), detail: "x".into() });
    assert_eq!(record(&released, &unexpected)["ending"], "failed");
    let transport = step(StepError::Transport { who: "alice".into(), detail: "x".into() });
    assert_eq!(record(&released, &transport)["ending"], "failed");
    let crossing = WireFacts {
        saw_481: true,
        bye: Some(Some(481)),
        bye_received: Some(Some(200)),
        ..answered()
    };
    assert_eq!(record(&crossing, &ok())["ending"], "answered");
}

/// A leg's own failed in-dialog requests ride the record's failures, naming
/// the leg; one still unanswered at the end is charged at the record's end.
#[test]
#[ignore = "slow lane: loadgen"]
fn a_leg_s_failed_request_is_a_failure_naming_the_leg() {
    let refer = WireFailure { at_ms: 7, method: "REFER".into(), code: Some(503), placed: None };
    let mut callee =
        LegFacts { role: "callee".into(), final_code: Some(200), ..LegFacts::default() };
    callee.failures.push(refer);
    callee.pending.insert((String::new(), 2002, "INFO".into()), awaiting("INFO", 8));
    let r = build(
        &META,
        &WireFacts { legs: vec![callee], bye: Some(Some(200)), ..answered() },
        &ok(),
        50,
    )
    .unwrap();
    assert_eq!(
        r["failures"],
        serde_json::json!([
            { "at_ms": 7, "kind": "dialog_request", "method": "REFER", "code": 503, "leg": "callee" },
            { "at_ms": 50, "kind": "dialog_request", "method": "INFO", "leg": "callee" },
        ])
    );
}
