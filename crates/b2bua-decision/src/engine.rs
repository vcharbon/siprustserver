//! [`CallDecisionEngine`]: the backend that decides how to handle a call.

use async_trait::async_trait;
use b2bua_core::decision::{
    CallDecisionError, CallFailureRequest, CallFailureResponse, CallReferRequest,
    CallReferResponse, CallReleaseRequest, CallReleaseResponse, NewCallOrigin, NewCallRequest,
    NewCallResponse,
};

/// The backend that decides how to handle a call. In production it is an HTTP
/// client; in tests it is the scripted adapter. A consult on a call that
/// pinned a config generation names it (ADR-0073): `new_call_under` is handed
/// it, and every other request carries it in its snapshot
/// ([`CallSnapshot::generation`](b2bua_core::decision::CallSnapshot::generation)).
#[async_trait]
pub trait CallDecisionEngine: Send + Sync {
    /// Decide routing/services for a new INVITE.
    async fn new_call(&self, req: NewCallRequest) -> Result<NewCallResponse, CallDecisionError>;
    /// Decide a new INVITE from `origin`: the generation its call pinned and
    /// the address the INVITE arrived from, which the call's record states.
    /// The router asks every new call's decision here, the first one and a
    /// re-ask on any node alike, each handed the same origin. By default
    /// [`new_call`](Self::new_call), for an engine that reads the request
    /// alone.
    async fn new_call_under(
        &self,
        _origin: NewCallOrigin,
        req: NewCallRequest,
    ) -> Result<NewCallResponse, CallDecisionError> {
        self.new_call(req).await
    }
    /// Decide failover vs terminate when a b-leg fails.
    async fn call_failure(
        &self,
        req: CallFailureRequest,
    ) -> Result<CallFailureResponse, CallDecisionError>;
    /// Decide a failure of the call from `origin` whose caller sent
    /// `invite`: the call's INVITE as received, rebuilt from the call's
    /// record and read as the new-call consult reads it, so an engine can
    /// decide the next attempt on what the caller sent. The router asks
    /// every failure consult here, each of a chain alike. By default
    /// [`call_failure`](Self::call_failure), for an engine that reads the
    /// request alone.
    async fn call_failure_under(
        &self,
        _origin: NewCallOrigin,
        _invite: NewCallRequest,
        req: CallFailureRequest,
    ) -> Result<CallFailureResponse, CallDecisionError> {
        self.call_failure(req).await
    }
    /// Authorize/deny a REFER transfer: the transfer service's consult.
    async fn call_refer(
        &self,
        req: CallReferRequest,
    ) -> Result<CallReferResponse, CallDecisionError>;
    /// Decide release vs reroute when a **subscribed** internal release event
    /// fires (max-call-duration first). Consulted only when
    /// the event kind is in `Call.subscriptions` AND the call carries a
    /// `callback_context` — otherwise the core acts locally and this is never
    /// called.
    ///
    /// **Defaulted for back-compat**: existing engines compile unchanged and
    /// behave exactly as before (every release event → local teardown); an
    /// engine opts into the release round-trip by overriding this.
    async fn call_release(
        &self,
        _req: CallReleaseRequest,
    ) -> Result<CallReleaseResponse, CallDecisionError> {
        Ok(CallReleaseResponse::Release { label: None, service_ext: Default::default() })
    }
}
