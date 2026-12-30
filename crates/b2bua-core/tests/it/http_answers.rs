//! The turn driver answers the HTTP request a service sent: the service's
//! rule reads its correlation id, its status and its entity bytes, and the
//! call awaits that answer no more.

use b2bua_core::rules::{Match, RuleAction, RuleDefinition, RuleHandleResult, SERVICE_LAYER};
use b2bua_core::turn_driver::{Driver, Outcome, Step};
use b2bua_sdk::event::CallEvent;
use call::CdrEventType;

/// The service sends one request per event of this topic, the payload its
/// correlation id.
const ASK: &str = "test-ask";

fn asks() -> RuleDefinition {
    RuleDefinition::core(
        "test-asks",
        SERVICE_LAYER,
        &[],
        Match::internal_event().topic(ASK),
        |ctx| {
            let CallEvent::InternalEvent { payload, .. } = ctx.event else { return None };
            Some(RuleHandleResult::new(vec![RuleAction::ServiceHttpRequest {
                correlation_id: payload.as_str()?.to_string(),
                endpoint: "/ask".into(),
                method: "POST".into(),
                headers: vec![],
                body: vec![],
                content_type: None,
                timeout_ms: None,
            }]))
        },
    )
}

/// The service notes each answer it reads on the call's record.
fn notes() -> RuleDefinition {
    RuleDefinition::core(
        "test-notes",
        SERVICE_LAYER,
        &[],
        Match::internal_event().topic("service-http-result").outcome("ok"),
        |ctx| {
            let CallEvent::InternalEvent { payload, body, .. } = ctx.event else { return None };
            let id = payload["correlation_id"].as_str()?;
            let status = payload["status"].as_u64()?;
            Some(RuleHandleResult::new(vec![RuleAction::AddCdrEvent {
                event_type: CdrEventType::Provisional,
                leg_id: "a".into(),
                status_code: None,
                reason: Some(format!("{id} {status} {body:?}")),
            }]))
        },
    )
}

fn ask(id: &str) -> Step {
    Step::Internal { leg: "a", topic: ASK, outcome: "ok", payload: serde_json::json!(id) }
}

#[test]
fn each_answer_reaches_the_request_awaited_longest() {
    let driver = Driver::new().with_rule(asks()).with_rule(notes());
    let mut call = driver.dial();
    let answer = |status, body: &[u8]| Step::HttpAnswers { status, body: body.to_vec() };
    assert!(matches!(call.try_step(answer(200, b"")), Outcome::Nothing), "nothing was asked");
    call.run([ask("first"), ask("second"), answer(200, &[0xff, 0]), answer(503, b"")]);
    let noted: Vec<_> = call.call().cdr_events.iter().filter_map(|e| e.reason.clone()).collect();
    assert_eq!(noted, ["first 200 [255, 0]", "second 503 []"]);
    assert!(matches!(call.try_step(answer(200, b"")), Outcome::Nothing), "both are answered");
}
