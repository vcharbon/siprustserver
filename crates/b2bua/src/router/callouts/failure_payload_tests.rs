//! The `call-failure-result` fold each answer of a `/call/failure` consult
//! leaves: its outcome and its whole payload, as the rules that apply it read
//! them.

use std::sync::Mutex;

use b2bua_sdk::failure_image::WITHHOLDS_FAILURE_IMAGE;
use serde_json::Value;
use sip_message::MultipartPart;
use sip_net_testkit::SimulatedSignalingNetwork;

use super::*;
use crate::decision::{
    BodyUpdate, CallDecisionEngine, CallDecisionError, CallFailureResponse, CallReferRequest,
    CallReferResponse, FailedPeerHeaders, HeaderUpdate, NewCallRequest, NewCallResponse,
    RedirectContact, RedirectDecision, RejectDecision, RouteDecision, SipDestination,
    SipHeaderUpdates,
};
use crate::decision_log::STACK_AUTHORED;
use crate::limiter::{
    AdmitOutcome, CallLimiter, LimiterReports, RefreshAnswer, RefreshCall, ReleaseAnswer,
};
use crate::router::test_support::node_deciding_on;

type Answer = Result<CallFailureResponse, CallDecisionError>;

/// An engine answering each failure consult with the next of its answers.
struct Answers(Mutex<Vec<Answer>>);

#[async_trait::async_trait]
impl CallDecisionEngine for Answers {
    async fn new_call(&self, _: NewCallRequest) -> Result<NewCallResponse, CallDecisionError> {
        Err(CallDecisionError::Unavailable("no new call here".into()))
    }
    async fn call_failure(&self, _: CallFailureRequest) -> Answer {
        self.0.lock().unwrap().remove(0)
    }
    async fn call_refer(
        &self,
        _: CallReferRequest,
    ) -> Result<CallReferResponse, CallDecisionError> {
        Err(CallDecisionError::Unavailable("no refer here".into()))
    }
}

/// A limiter at its cap on every id.
struct AtCap;

#[async_trait::async_trait]
impl CallLimiter for AtCap {
    fn admit_budget(&self) -> Duration {
        crate::limiter::LOCAL_ADMIT_BUDGET
    }
    async fn admit(
        &self,
        _: &str,
        change: u64,
        _: &LimiterHeld,
        entries: &[LimiterEntry],
        _: bool,
    ) -> AdmitOutcome {
        let held = LimiterHeld { change, entries: Vec::new() };
        AdmitOutcome::Rejected { limiter_id: entries[0].id.clone(), held }
    }
    async fn release(&self, _: &[String]) -> ReleaseAnswer {
        ReleaseAnswer::Released
    }
    async fn refresh(&self, _: &[RefreshCall]) -> RefreshAnswer {
        RefreshAnswer::Unavailable
    }
    fn report_to(&self, _: LimiterReports) {}
}

/// The fold of a consult on bob's 486, the engine giving `answers` in turn.
async fn fold(answers: Vec<Answer>) -> (&'static str, Value) {
    let net = SimulatedSignalingNetwork::new(1);
    let engine = Arc::new(Answers(Mutex::new(answers)));
    let node = node_deciding_on(&net, "w0", engine, Arc::new(AtCap)).await;
    let ctx = node.core.router_ctx().clone();
    let request = json!({
        "origin": "external", "sip_code": 486, "sip_reason": "Busy Here", "failed_leg_id": "b-1",
    });
    let limiter = CallLimiterState::uncounted("call-1#k".into());
    let admits = ConsultAdmits { first_change: 3, may_hold: false };
    let bound = || Duration::from_secs(5);
    let snapshot = (CallSnapshot::default(), None);
    failure_outcome(&ctx, &limiter, admits, snapshot, &request, &bound).await
}

fn headers() -> Option<SipHeaderUpdates> {
    Some([("Subject".to_string(), HeaderUpdate::line("again"))].into_iter().collect())
}

fn slices() -> std::collections::BTreeMap<String, Value> {
    [("announcement".to_string(), json!({ "clip": 1 }))].into_iter().collect()
}

fn reject() -> RejectDecision {
    RejectDecision {
        reject_code: 480,
        reject_reason: Some("Temporarily Unavailable".into()),
        update_headers: headers(),
        service_ext: slices(),
        label: Some("plan-7".into()),
        failed_peer_headers: FailedPeerHeaders::Withheld,
    }
}

fn route() -> RouteDecision {
    RouteDecision {
        destination: SipDestination::new("192.0.2.7", 5071),
        new_ruri: Some("sip:carol@192.0.2.7:5071".into()),
        new_from: Some("sip:alice@example.com".into()),
        new_to: Some("sip:carol@example.com".into()),
        update_headers: headers(),
        update_body: BodyUpdate::Keep,
        no_answer_ms: Some(800),
        call_limiter: Vec::new(),
        callback_context: Some("second".into()),
        features: crate::decision::default_platform_features(),
        service_ext: slices(),
        subscriptions: Vec::new(),
        trace: false,
        label: Some("plan-7".into()),
    }
}

/// The payload of `route()`'s fold.
fn route_payload() -> Value {
    json!({
        "destination": { "host": "192.0.2.7", "port": 5071 },
        "new_ruri": "sip:carol@192.0.2.7:5071",
        "new_from": "sip:alice@example.com",
        "new_to": "sip:carol@example.com",
        "update_headers": { "Subject": ["again"] },
        "no_answer_ms": 800,
        "callback_context": "second",
        "features": serde_json::to_value(crate::decision::default_platform_features()).unwrap(),
        "service_ext": { "announcement": { "clip": 1 } },
        "subscriptions": [],
        "limiter_admit": { "key": "call-1#k", "change": 3, "entries": [], "outcome": "not_sent" },
        "failed_leg_id": "b-1",
        "label": "plan-7",
    })
}

#[tokio::test(start_paused = true)]
async fn a_route_folds_what_the_leg_is_dialled_with() {
    let (outcome, payload) = fold(vec![Ok(CallTreatment::Route(route()))]).await;
    assert_eq!((outcome, payload), ("failover", route_payload()));
}

#[tokio::test(start_paused = true)]
async fn a_route_folds_each_body_directive_apart() {
    let part = MultipartPart {
        content_type: "text/plain".into(),
        headers: vec![("Content-ID".into(), "<a@example.com>".into())],
        payload: b"hi".to_vec(),
    };
    for (update_body, key, stated) in [
        (BodyUpdate::Drop, "update_body", Value::Null),
        (BodyUpdate::Replace("v=0".into()), "update_body", json!("v=0")),
        (
            BodyUpdate::AttachParts(vec![part]),
            "attach_parts",
            json!([{
                "content_type": "text/plain",
                "headers": [["Content-ID", "<a@example.com>"]],
                "payload": "aGk=",
            }]),
        ),
    ] {
        let route = RouteDecision { update_body, ..route() };
        let (_, payload) = fold(vec![Ok(CallTreatment::Route(route))]).await;
        let mut expected = route_payload();
        expected[key] = stated;
        assert_eq!(payload, expected);
    }
}

#[tokio::test(start_paused = true)]
async fn a_reject_folds_its_final_and_withholds_the_failed_peer_headers() {
    let (outcome, payload) = fold(vec![Ok(CallTreatment::Reject(reject()))]).await;
    let expected = json!({
        "code": 480,
        "reason": "Temporarily Unavailable",
        "update_headers": { "Subject": ["again"] },
        "failed_leg_id": "b-1",
        "service_ext": { "announcement": { "clip": 1 } },
        "label": "plan-7",
        WITHHOLDS_FAILURE_IMAGE: true,
    });
    assert_eq!((outcome, payload), ("reject", expected));
}

#[tokio::test(start_paused = true)]
async fn a_redirect_folds_its_contacts() {
    let redirect = RedirectDecision {
        code: 302,
        reason: Some("Moved Temporarily".into()),
        contacts: vec![RedirectContact::new("sip:carol@example.com")],
        update_headers: None,
        service_ext: Default::default(),
        label: None,
    };
    let (outcome, payload) = fold(vec![Ok(CallTreatment::Redirect(redirect))]).await;
    let expected = json!({
        "code": 302,
        "reason": "Moved Temporarily",
        "contacts": [{ "uri": "sip:carol@example.com", "q": null }],
        "failed_leg_id": "b-1",
    });
    assert_eq!((outcome, payload), ("redirect", expected));
}

#[tokio::test(start_paused = true)]
async fn a_relay_folds_the_failed_final() {
    let relay = CallTreatment::Relay { label: Some("plan-7".into()) };
    let (outcome, payload) = fold(vec![Ok(relay)]).await;
    let expected = json!({
        "status": 486, "reason": "Busy Here", "origin": "external", "failed_leg_id": "b-1",
        "label": "plan-7",
    });
    assert_eq!((outcome, payload), ("terminate", expected));
}

#[tokio::test(start_paused = true)]
async fn an_engine_refusal_folds_its_final_on_the_stacks_account() {
    let refused = CallDecisionError::Refused { code: 501, reason: None, update_headers: headers() };
    let (outcome, payload) = fold(vec![Err(refused)]).await;
    let expected = json!({
        "code": 501,
        "update_headers": { "Subject": ["again"] },
        "failed_leg_id": "b-1",
        STACK_AUTHORED: true,
    });
    assert_eq!((outcome, payload), ("reject", expected));
}

#[tokio::test(start_paused = true)]
async fn an_unanswered_consult_folds_a_bare_503() {
    let (outcome, payload) = fold(vec![Err(CallDecisionError::Unavailable("down".into()))]).await;
    let expected = json!({
        "code": 503, "failed_leg_id": "b-1", "origin": "decision_unavailable",
        STACK_AUTHORED: true,
    });
    assert_eq!((outcome, payload), ("reject", expected));
}

/// A reject answering the consult a limiter refusal raised states that
/// origin, and carries the refused admit and the route it refused.
#[tokio::test(start_paused = true)]
async fn a_reject_after_a_limiter_refusal_states_its_origin() {
    let entry = LimiterEntry { id: "trunk".into(), limit: 1 };
    let capped = RouteDecision { call_limiter: vec![entry], ..route() };
    let answers = vec![Ok(CallTreatment::Route(capped)), Ok(CallTreatment::Reject(reject()))];
    let (outcome, payload) = fold(answers).await;
    assert_eq!(outcome, "reject");
    assert_eq!(payload["origin"], "call_limiter");
    assert_eq!(payload["limiter_admit"]["change"], 3);
    assert_eq!(payload["limiter_admit"]["entries"][0]["id"], "trunk");
    assert_eq!(payload[crate::attempts::REFUSED_ROUTES].as_array().map(Vec::len), Some(1));
}
