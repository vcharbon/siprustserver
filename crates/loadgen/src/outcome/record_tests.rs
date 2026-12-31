use scenario_harness::actor::FailedAt;
use serde_json::json;

use super::*;
use crate::class::Panicked;
use crate::outcome::wire::{Awaiting, LegFacts, LegRequest, WireFailure};

/// `stated`, a `failures` entry, with every key it does not state null.
fn entry(stated: Value) -> Value {
    let mut full = failure(0, "", None);
    for (k, v) in stated.as_object().expect("an entry is an object") {
        full[k] = v.clone();
    }
    full
}

/// A `method` request first sent at `sent_at`, awaiting its final.
fn awaiting(method: &str, sent_at: i64) -> Awaiting {
    Awaiting {
        method: method.into(),
        sent_at,
        placed: 0,
        setup_refused: false,
        body: None,
        lost_2xx_ms: vec![],
    }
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
    build(&META, wire, outcome, 9_000, &Produced::default()).expect("a placed call has a record")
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
    assert_eq!(r["failures"][0]["rule"], Value::Null);
    assert_eq!(r["producer_verdict"], "panic");
    let sited = Panicked { message: "boom".into(), site: Some("x/src/y.rs:3".into()) };
    let r = record(&placed(), &CallOutcome::Panic(sited));
    assert_eq!(r["failures"][0]["rule"], "x/src/y.rs:3");
    assert_eq!(r["failures"][0]["detail"], "panic: boom");
}

/// After answer: a 481 cuts the call, a BYE with no final strands it, and an
/// in-dialog request's non-2xx final is a `dialog_request` failure.
#[test]
#[ignore = "slow lane: loadgen"]
fn after_answer_the_dialog_facts_name_the_ending() {
    let failed = WireFailure {
        at_ms: 2_000,
        method: "INVITE".into(),
        code: Some(481),
        placed: None,
        body: None,
    };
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
        entry(json!({ "at_ms": 2_000, "kind": "dialog_request", "method": "INVITE", "code": 481 }))
    );
    let r = record(&WireFacts { bye: Some(None), ..answered() }, &timeout());
    assert_eq!(
        (r["ending"].clone(), r["phase_reached"].clone()),
        (json!("stranded"), json!("answered"))
    );
    let r = record(&WireFacts { bye_received: Some(Some(200)), ..answered() }, &timeout());
    assert_eq!(r["ending"], "cut", "a BYE the caller did not wait for");
}

/// A call the callee's BYE cut ends at that BYE: a caller's request answered
/// 481 after it and a leg's request left unanswered are dated at that BYE,
/// never past it.
#[test]
#[ignore = "slow lane: loadgen"]
fn no_failure_of_a_cut_call_is_dated_past_the_bye_that_cut_it() {
    let late = WireFailure {
        at_ms: 6_000,
        method: "INVITE".into(),
        code: Some(481),
        placed: None,
        body: None,
    };
    let mut callee =
        LegFacts { role: "callee".into(), final_code: Some(200), ..LegFacts::default() };
    callee.pending.insert((String::new(), 2002, "INFO".into()), awaiting("INFO", 4_000));
    let wire = WireFacts {
        bye_received: Some(Some(200)),
        bye_received_at_ms: Some(5_000),
        failures: vec![late],
        legs: vec![callee],
        ..answered()
    };
    let r = record(&wire, &timeout());
    assert_eq!((r["ending"].clone(), r["ended_at_ms"].clone()), (json!("cut"), json!(5_000)));
    let instants: Vec<&Value> =
        r["failures"].as_array().unwrap().iter().map(|f| &f["at_ms"]).collect();
    assert_eq!(instants, [&json!(5_000), &json!(5_000)], "{r}");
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
        offending: Some(4),
        charged: None,
        counterpart: None,
        at_ms: Some(2_500),
    };
    let r = record(
        &WireFacts { bye_received: Some(Some(200)), ..answered() },
        &CallOutcome::RfcAuditFail(vec![finding]),
    );
    assert_eq!(r["ending"], "answered");
    assert_eq!(r["failures"][0]["wire_at_ms"], 2_500, "the message at fault, seen at the end");
    assert_eq!(r["failures"][0]["at_ms"], r["ended_at_ms"]);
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
            json!([entry(json!({
                "at_ms": 9_000,
                "kind": "protocol",
                "rule": "step-timeout",
                "step": "established",
                "detail": format!("step established timed out: {}", step_cause(&outcome)),
            }))])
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
    assert_eq!(r["legs"][1]["received"], json!([]));
}

/// A call refused before any datagram, or one that sent no INVITE, has no
/// record.
#[test]
#[ignore = "slow lane: loadgen"]
fn a_call_never_placed_has_no_record() {
    assert!(build(
        &META,
        &placed(),
        &CallOutcome::Rejected("key_in_flight"),
        1,
        &Produced::default()
    )
    .is_none());
    assert!(build(
        &META,
        &WireFacts::default(),
        &CallOutcome::Panic("p".into()),
        1,
        &Produced::default()
    )
    .is_none());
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
        json!([entry(json!({ "at_ms": 9_000, "kind": "dialog_request", "method": "INVITE" }))])
    );
}

/// After answer, `stranded` is a BYE without a final and nothing else: a
/// released dialog after a timed-out request is `answered`, one never
/// released `failed`, its failures the step timeout and the unreleased
/// dialog, each under its own rule.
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
    let rules: Vec<&Value> = r["failures"].as_array().unwrap().iter().map(|f| &f["rule"]).collect();
    assert_eq!(rules, [&json!("step-timeout"), &json!("never-released")]);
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

/// A detail over its bound ends after a whole word, marked as cut; one within
/// it is whole.
#[test]
#[ignore = "slow lane: loadgen"]
fn a_detail_cut_at_its_bound_says_so() {
    let stated = |detail: String| {
        let r = record(&answered(), &step(StepError::Transport { who: "alice".into(), detail }));
        r["failures"][0]["detail"].as_str().expect("a detail").to_owned()
    };
    let cut = stated("réponse ".repeat(40));
    assert!(cut.ends_with("réponse ..."), "{cut}");
    assert!(cut.len() <= 160, "{} bytes: {cut}", cut.len());
    let whole = stated("refused".into());
    assert!(!whole.ends_with("..."), "{whole}");
}

/// A leg's own failed in-dialog requests ride the record's failures, naming
/// the leg; one still unanswered at the end is charged at the record's end.
#[test]
#[ignore = "slow lane: loadgen"]
fn a_leg_s_failed_request_is_a_failure_naming_the_leg() {
    let refer =
        WireFailure { at_ms: 7, method: "REFER".into(), code: Some(503), placed: None, body: None };
    let mut callee =
        LegFacts { role: "callee".into(), final_code: Some(200), ..LegFacts::default() };
    callee.failures.push(refer);
    callee.pending.insert((String::new(), 2002, "INFO".into()), awaiting("INFO", 8));
    let r = build(
        &META,
        &WireFacts { legs: vec![callee], bye: Some(Some(200)), ..answered() },
        &ok(),
        50,
        &Produced::default(),
    )
    .unwrap();
    assert_eq!(
        r["failures"],
        serde_json::json!([
            entry(
                json!({ "at_ms": 7, "kind": "dialog_request", "method": "REFER", "code": 503, "leg": "callee" })
            ),
            entry(
                json!({ "at_ms": 50, "kind": "dialog_request", "method": "INFO", "leg": "callee" })
            ),
        ])
    );
}

/// The cause of the step `outcome` failed at, as a failure's detail states it.
fn step_cause(outcome: &CallOutcome) -> String {
    match outcome {
        CallOutcome::Step { cause, .. } => cause.to_string(),
        _ => String::new(),
    }
}

/// The final's source: a final of the code a callee leg's own INVITE drew is
/// that leg's, relayed; another the SUT's own; both with the final's Server
/// and User-Agent. No final, no source.
#[test]
#[ignore = "slow lane: loadgen"]
fn the_final_names_its_source() {
    let leg = |role: &str, code, at| LegFacts {
        role: role.into(),
        final_code: Some(code),
        final_at_ms: Some(at),
        ..LegFacts::default()
    };
    let busy = leg("bob", 486, 1_100);
    let relayed = WireFacts {
        legs: vec![busy.clone()],
        final_server: Some("sut/1.0".into()),
        ..rejected(486, None)
    };
    assert_eq!(
        record(&relayed, &ok())["final_source"],
        json!({ "leg": "bob", "server": "sut/1.0", "user_agent": null })
    );
    let own =
        WireFacts { legs: vec![busy], final_user_agent: Some("ua".into()), ..rejected(480, None) };
    assert_eq!(
        record(&own, &ok())["final_source"],
        json!({ "leg": null, "server": null, "user_agent": "ua" })
    );
    assert_eq!(record(&placed(), &timeout())["final_source"], Value::Null);
    let rerouted = WireFacts {
        legs: vec![leg("bob", 486, 1_050), leg("carol", 486, 1_150)],
        ..rejected(486, None)
    };
    assert_eq!(final_leg(&rerouted), Some("carol"), "the latest leg's final before the caller's");
    let late = WireFacts { legs: vec![leg("bob", 486, 1_300)], ..rejected(486, None) };
    assert_eq!(final_leg(&late), None, "a leg's final after the caller's relays nothing");
}

/// The record states the case of loadgen's class, null for none, and the
/// messages each side crossed by label: what the side sent and re-sent,
/// what it received and received again.
#[test]
#[ignore = "slow lane: loadgen"]
fn the_record_states_its_case_and_each_side_s_messages() {
    use crate::mux::{ArrowKey, ArrowStat};
    let arrow = |from: &str, to: &str, label: &str, nth: u32, stat: (u64, u64, u64)| {
        let key = ArrowKey { from: from.into(), to: to.into(), label: label.into(), nth };
        let (count, duplicates, resent) = stat;
        (key, ArrowStat { count, duplicates, resent, offset_ms_sum: 0.0 })
    };
    let arrows = [
        arrow("alice", "SUT", "INVITE", 1, (1, 0, 2)),
        arrow("SUT", "alice", "200 (INVITE)", 1, (1, 1, 0)),
        arrow("alice", "SUT", "PRACK", 1, (1, 0, 0)),
        arrow("alice", "SUT", "PRACK", 2, (1, 0, 1)),
        arrow("SUT", "bob", "INVITE", 1, (1, 3, 0)),
    ];
    let produced =
        Produced { case: "alice-ack-0@established", messages: &arrows, ..Produced::default() };
    let r = build(&META, &answered(), &timeout(), 9_000, &produced).unwrap();
    assert_eq!(r["producer_case"], "alice-ack-0@established");
    let counts = |sent, resent, received, duplicates| json!({ "sent": sent, "resent": resent, "received": received, "duplicates": duplicates });
    assert_eq!(
        r["messages"],
        json!({
            "alice": {
                "INVITE": counts(1, 2, 0, 0),
                "200 (INVITE)": counts(0, 0, 1, 1),
                "PRACK": counts(2, 1, 0, 0),
            },
            "bob": { "INVITE": counts(0, 0, 1, 3) },
        })
    );
    assert_eq!(record(&answered(), &ok())["producer_case"], Value::Null);
}

/// A failure of loadgen's own result names its rule (an RFC rule id, a
/// check), or the step and the code a wrong status drew.
#[test]
#[ignore = "slow lane: loadgen"]
fn a_result_failure_names_its_rule_or_step() {
    let finding = sip_net_testkit::RfcFinding {
        rule: "ack-cseq-matches-invite".to_string(),
        lane: "10.0.0.1:5060".to_string(),
        detail: "d".to_string(),
        advisory: false,
        offending: None,
        charged: None,
        counterpart: None,
        at_ms: None,
    };
    let wire = WireFacts { bye: Some(Some(200)), ..answered() };
    let r = record(&wire, &CallOutcome::RfcAuditFail(vec![finding]));
    assert_eq!(r["failures"][0]["rule"], "ack-cseq-matches-invite");
    let transport = step(StepError::Transport { who: "alice".into(), detail: "x".into() });
    let r = record(&rejected(503, None), &transport);
    assert_eq!(
        (r["failures"][0]["kind"].clone(), r["failures"][0]["step"].clone()),
        (json!("transport"), json!("established"))
    );
}

/// An accepted call is degraded by a failed in-dialog exchange of any side:
/// a non-2xx final, or a request left unanswered, each named
/// `<side>.<method>.<code|unanswered>`; a refusal another side of the call
/// sent itself (a callee leg's 488 to the re-INVITE, relayed) degrades
/// nothing, nor does any outcome other than ok. The record states the
/// degraded verdict, its accepted ending and its case.
#[test]
#[ignore = "slow lane: loadgen"]
fn a_failed_exchange_degrades_an_accepted_call() {
    let fail = |method: &str, code: Option<u16>| WireFailure {
        at_ms: 2_000,
        method: method.into(),
        code,
        placed: None,
        body: None,
    };
    let mut wire = WireFacts { bye: Some(Some(200)), ..answered() };
    wire.failures.push(fail("PRACK", Some(500)));
    wire.failures.push(fail("INVITE", Some(488)));
    wire.pending.insert((String::new(), 4, "INFO".into()), awaiting("INFO", 3_000));
    let mut bob = LegFacts { role: "bob".into(), final_code: Some(200), ..LegFacts::default() };
    bob.sent_finals.push(("INVITE".into(), 488));
    bob.failures.push(fail("UPDATE", Some(491)));
    wire.legs.push(bob);
    let outcome = degraded(ok(), &wire);
    let CallOutcome::Degraded { branch, failed } = &outcome else { panic!("{outcome:?}") };
    assert_eq!(*branch, "answered");
    assert_eq!(failed, &["caller.PRACK.500", "caller.INFO.unanswered", "bob.UPDATE.491"]);
    assert_eq!(ResultClass::from(&outcome).label(), "degraded");
    assert_eq!(outcome.case(None), "bob.UPDATE.491+caller.INFO.unanswered+caller.PRACK.500");
    let r = build(&META, &wire, &outcome, 9_000, &Produced { case: "c", ..Produced::default() })
        .unwrap();
    assert_eq!(
        (r["producer_verdict"].clone(), r["ending"].clone()),
        (json!("degraded:answered"), json!("answered"))
    );

    let clean = WireFacts { bye: Some(Some(200)), ..answered() };
    assert!(matches!(degraded(ok(), &clean), CallOutcome::Ok { branch: "answered" }));
    assert!(matches!(degraded(timeout(), &wire), CallOutcome::Step { .. }));
}

/// A failed call's own audit rides its record after its failure: each
/// finding a `protocol` failure naming its rule, its detail led by "audit of
/// the failed call", and the call stays failed.
#[test]
#[ignore = "slow lane: loadgen"]
fn a_failed_calls_audit_rides_its_record_after_the_failure() {
    let finding = sip_net_testkit::RfcFinding {
        rule: "unacked-2xx-not-cleared".into(),
        lane: "10.0.0.1:5060".into(),
        detail: "2xx retransmitted past 64*T1".into(),
        advisory: false,
        offending: None,
        charged: Some("SUT".into()),
        counterpart: None,
        at_ms: None,
    };
    let beside = [finding];
    let produced = Produced { beside: &beside, ..Produced::default() };
    let r = build(&META, &answered(), &timeout(), 9_000, &produced).unwrap();
    assert_eq!(r["producer_verdict"], ResultClass::from(&timeout()).label());
    let failures = r["failures"].as_array().expect("failures is an array");
    let last = failures.last().expect("the audit's entry");
    assert_eq!(last["kind"], "protocol");
    assert_eq!(last["rule"], "unacked-2xx-not-cleared");
    assert_eq!(
        last["detail"],
        "audit of the failed call: unacked-2xx-not-cleared charged=SUT lane=10.0.0.1:5060 :: \
         2xx retransmitted past 64*T1"
    );
    assert!(failures.len() >= 2, "the step's own failure comes first: {failures:?}");
}
