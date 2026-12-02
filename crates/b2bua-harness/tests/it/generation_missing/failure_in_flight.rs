//! The turn that finds a call's generation missing folds a `/call/failure`
//! consult: the caller's 503 is the stack's own refusal and carries nothing
//! of the failed callee (ADR-0017 X2).
//!
//!   alice ──▶ b2bua (w0) ──▶ bob

use std::sync::Arc;

use async_trait::async_trait;
use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{
    CallDecisionEngine, CallDecisionError, CallFailureRequest, CallFailureResponse,
    CallReferRequest, CallReferResponse, CallTreatment, NewCallRequest, NewCallResponse,
};
use b2bua_harness::{B2buaScene, B2buaSut, BOB_PORT};
use call::TerminationCause;
use scenario_harness::callflow::OFFER_SDP;
use sip_message::header::HeaderName;
use tokio::sync::Notify;

use super::{ended_missing_then_hung_up, endings, retire_the_first_generation, Retiring};

/// Routes every call to bob, and answers a failure consult `Relay` once
/// `released` is notified.
struct HeldConsult {
    released: Notify,
}

#[async_trait]
impl CallDecisionEngine for HeldConsult {
    async fn new_call(&self, _req: NewCallRequest) -> Result<NewCallResponse, CallDecisionError> {
        let mut route = route_to("127.0.0.1", BOB_PORT);
        route.callback_context = Some("ctx".into());
        Ok(NewCallResponse::Route(route))
    }
    async fn call_failure(
        &self,
        _req: CallFailureRequest,
    ) -> Result<CallFailureResponse, CallDecisionError> {
        self.released.notified().await;
        Ok(CallTreatment::Relay { label: None })
    }
    async fn call_refer(
        &self,
        _req: CallReferRequest,
    ) -> Result<CallReferResponse, CallDecisionError> {
        Ok(CallReferResponse::Reject { code: 501, reason: None, label: None })
    }
}

/// Bob refuses 503 with his diagnostics; while the failure consult is in
/// flight the call's generation is retired, so the consult's fold is the
/// turn that finds it missing: alice gets the bare 503 with none of bob's
/// lines, under `admission`.
#[tokio::test(start_paused = true)]
async fn a_failure_fold_meeting_a_missing_generation_refuses_with_nothing_of_the_callee() {
    let source = Retiring::holding(1);
    let engine = Arc::new(HeldConsult { released: Notify::new() });
    let held = engine.clone();
    let generations = source.clone();
    let s = B2buaScene::with_b2bua("generation-missing-failure-fold", move |_bob| {
        B2buaSut::builder(held).generations(generations)
    })
    .await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER_SDP).through(s.b2bua.addr).send().await;
    s.bob
        .receive("INVITE")
        .await
        .respond(503, "Service Unavailable")
        .with_header("Warning", "399 gw.example \"Refused by ISUP\"")
        .with_header("Reason", "SIP;cause=503;text=\"gateway overload\"")
        .with_header("P-Charging-Vector", "icid-value=\"cv-bleg-missing\"")
        .await;
    s.bob.receive("ACK").await;
    let mut created_under_two = retire_the_first_generation(&s, &source).await;
    engine.released.notify_one();

    let refused = call.expect(503).await;
    let raw = |name: &str| -> Vec<String> {
        refused.raw(HeaderName::from(name)).map(str::to_string).collect()
    };
    assert_eq!(raw("Warning"), Vec::<String>::new(), "bob's Warning does not explain it");
    assert_eq!(raw("Reason"), Vec::<String>::new(), "bob's Reason is not its cause");
    assert_eq!(raw("P-Charging-Vector"), Vec::<String>::new(), "it correlates no charging");
    assert_eq!(s.b2bua.metrics().config_generation_missing_total(), 1);

    s.hangup(&mut created_under_two).await;
    assert_eq!(endings(&s).await, ended_missing_then_hung_up(TerminationCause::Admission));
    let _report = s.finish().await;
}
