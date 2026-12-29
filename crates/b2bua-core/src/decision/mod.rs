//! The decision seam's values and folds (ADR-0052 §7): the DTOs a consult
//! sends and answers with, what the new-call consult is handed beside its
//! request ([`NewCallOrigin`]) and what a failure consult is
//! ([`FailureCaller`]), the error a consult that gave no decision
//! states, and the folds that apply an answer to the call — the route up to its admit
//! and dialled ([`route_fold`]), the limiter-reject failover
//! ([`failover_fold`]), the reject and redirect ([`apply_reject`]) — and the
//! payloads a consult answered off the call's turn comes back to it with
//! ([`failure_fold`], [`route_payload`]). The consults themselves are the shell's.

pub mod apply_reject;
mod error;
pub mod failover_fold;
mod failure_caller;
pub mod failure_fold;
mod new_call_origin;
mod no_answer;
pub mod route_fold;
pub mod route_payload;
mod schemas;

pub use b2bua_sdk::header_update::{header_lines, payload_lines, HeaderUpdate, SipHeaderUpdates};
pub use b2bua_sdk::redirect_contact::{ContactParam, RedirectContact};
pub use error::CallDecisionError;
pub use failure_caller::FailureCaller;
pub use new_call_origin::NewCallOrigin;
pub use no_answer::no_answer_deadline;
pub use route_fold::MAX_LIMITER_FAILOVER;
pub use schemas::{
    default_platform_features, read_stated_port, BodyUpdate, CallFailureRequest,
    CallFailureResponse, CallReferRequest, CallReferResponse, CallReleaseRequest,
    CallReleaseResponse, CallSnapshot, CallTreatment, FailedPeerHeaders, FailureInfo,
    FeatureActivations, LegSnapshot, NewCallRequest, NewCallResponse, RedirectDecision,
    RejectDecision, RouteDecision, SipDestination,
};
