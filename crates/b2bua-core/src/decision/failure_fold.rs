//! The `call-failure-result` fold of a `/call/failure` consult's answer: the
//! outcome and the payload the failover rules apply.

use std::collections::BTreeMap;

use b2bua_sdk::failure_image::WITHHOLDS_FAILURE_IMAGE;
use call::AdmitReport;
use serde::Serialize;
use serde_json::{json, Value};

use super::{
    route_payload, CallDecisionError, CallFailureResponse, CallTreatment, FailedPeerHeaders,
    RedirectContact, SipHeaderUpdates,
};
use crate::decision_log::STACK_AUTHORED;
use crate::fold_payload::{put, to_payload};
use crate::{failure_terminate, failure_unavailable};

#[derive(Serialize)]
struct FailureRejectPayload {
    code: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    update_headers: Option<SipHeaderUpdates>,
    failed_leg_id: String,
    /// `call_limiter` when this resolution answers a limiter refusal rather
    /// than the failed peer's final — the a-facing mint then carries none of
    /// the peer's relayed headers (ADR-0017 X2).
    #[serde(skip_serializing_if = "Option::is_none")]
    origin: Option<&'static str>,
    /// The reject's service slices, merged by the fold as a route's are.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    service_ext: BTreeMap<String, serde_json::Value>,
    /// The decision's label, for the fold's `MarkDecision`.
    #[serde(skip_serializing_if = "Option::is_none")]
    label: Option<String>,
}

#[derive(Serialize)]
struct FailureRedirectPayload {
    code: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    /// Each `{uri, q, params?}`, `q` emitted even when null: the pinned shape
    /// [`RedirectContact::from_json`] reads back.
    contacts: Vec<RedirectContact>,
    #[serde(skip_serializing_if = "Option::is_none")]
    update_headers: Option<SipHeaderUpdates>,
    failed_leg_id: String,
    /// See [`FailureRejectPayload::origin`].
    #[serde(skip_serializing_if = "Option::is_none")]
    origin: Option<&'static str>,
    /// The redirect's service slices, merged by the fold as a route's are.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    service_ext: BTreeMap<String, serde_json::Value>,
    /// The decision's label, for the fold's `MarkDecision`.
    #[serde(skip_serializing_if = "Option::is_none")]
    label: Option<String>,
}

/// The fold of `answer`, the consult the seed rule raised with `request`: its
/// outcome and its payload. `admitted` is the report of the admit of a
/// route's limiter set, read for a route alone; `limiter_refused` says the
/// consult answered follows a route the limiter refused, so its final answers
/// that refusal and not the failed peer's. A relay echoes the failed final's
/// status and reason; an engine's stated refusal is the fold a reject takes,
/// on the stack's own account.
pub fn failure_fold(
    answer: Result<CallFailureResponse, CallDecisionError>,
    admitted: Option<AdmitReport>,
    request: &Value,
    limiter_refused: bool,
) -> (&'static str, Value) {
    let failed_leg_id = failure_terminate::failed_leg_id(request).to_string();
    let origin = limiter_refused.then_some("call_limiter");
    match answer {
        Ok(CallTreatment::Route(route)) => {
            ("failover", route_payload::payload(route, admitted, Some(failed_leg_id)))
        }
        Ok(CallTreatment::Reject(rj)) => {
            let withholds = rj.failed_peer_headers == FailedPeerHeaders::Withheld;
            let mut payload = to_payload(FailureRejectPayload {
                code: rj.reject_code,
                reason: rj.reject_reason,
                update_headers: rj.update_headers,
                failed_leg_id,
                origin,
                service_ext: rj.service_ext,
                label: rj.label,
            });
            if withholds {
                put(&mut payload, WITHHOLDS_FAILURE_IMAGE, json!(true));
            }
            ("reject", payload)
        }
        Ok(CallTreatment::Redirect(rd)) => (
            "redirect",
            to_payload(FailureRedirectPayload {
                code: rd.code,
                reason: rd.reason,
                contacts: rd.contacts,
                update_headers: rd.update_headers,
                failed_leg_id,
                origin,
                service_ext: rd.service_ext,
                label: rd.label,
            }),
        ),
        Ok(CallTreatment::Relay { label }) => {
            (failure_terminate::OUTCOME, failure_terminate::payload(request, &failed_leg_id, label))
        }
        Err(CallDecisionError::Refused { code, reason, update_headers }) => {
            let mut payload = to_payload(FailureRejectPayload {
                code,
                reason,
                update_headers,
                failed_leg_id,
                origin,
                service_ext: BTreeMap::new(),
                label: None,
            });
            put(&mut payload, STACK_AUTHORED, json!(true));
            ("reject", payload)
        }
        Err(CallDecisionError::Unavailable(_)) => {
            (failure_unavailable::OUTCOME, failure_unavailable::payload(request))
        }
    }
}
