//! The re-ask's consult is handed the origin the call's record states.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use call::{CallBodyCodec, MsgpackCodec};

use crate::config::B2buaConfig;
use crate::decision::test_adapter::reject;
use crate::decision::{
    CallDecisionEngine, CallDecisionError, CallFailureRequest, CallFailureResponse,
    CallReferRequest, CallReferResponse, CallTreatment, NewCallOrigin, NewCallRequest,
    NewCallResponse,
};
use crate::initial_invite::build_initial_call;
use crate::router::test_support::{invite, node_deciding};
use crate::setup_budget::SetupBudget;

/// A decision engine that refuses every call 480 and keeps the origin each
/// new-call consult was handed.
struct RecordingOrigins(Mutex<Vec<NewCallOrigin>>);

#[async_trait]
impl CallDecisionEngine for RecordingOrigins {
    async fn new_call(&self, _req: NewCallRequest) -> Result<NewCallResponse, CallDecisionError> {
        Ok(reject(480, "Temporarily Unavailable"))
    }

    async fn new_call_under(
        &self,
        origin: NewCallOrigin,
        req: NewCallRequest,
    ) -> Result<NewCallResponse, CallDecisionError> {
        self.0.lock().unwrap().push(origin);
        self.new_call(req).await
    }

    async fn call_failure(
        &self,
        _req: CallFailureRequest,
    ) -> Result<CallFailureResponse, CallDecisionError> {
        Ok(CallTreatment::Relay { label: None })
    }

    async fn call_refer(
        &self,
        _req: CallReferRequest,
    ) -> Result<CallReferResponse, CallDecisionError> {
        Ok(CallReferResponse::Reject { code: 501, reason: None, label: None })
    }
}

/// The re-ask of a call another node created is handed the source that
/// node's record states, the address the caller's INVITE arrived from, not
/// the host its Via's sent-by names (10.0.0.9): the record crossed the codec,
/// as a takeover reads it.
#[tokio::test(start_paused = true)]
async fn a_reask_is_handed_the_source_the_record_states() {
    let recording = Arc::new(RecordingOrigins(Mutex::default()));
    let net = sip_net_testkit::SimulatedSignalingNetwork::new(1);
    let node = node_deciding(&net, "w0", recording.clone(), |_| {}, Vec::new()).await;
    let ctx = node.core.router_ctx().clone();
    let source = SocketAddr::from(([192, 0, 2, 10], 5070));
    let config = B2buaConfig { self_ordinal: "w0".into(), ..Default::default() };
    let invite = invite("w0", "w1", "undecided-source");
    let created = build_initial_call(&invite, source, &config, &mut sip_ids::TurnIds::fixed(1), 0);
    let codec = MsgpackCodec::new();
    let call = codec.decode(&codec.encode(&created).unwrap()).unwrap();
    let call_ref = call.call_ref.clone();
    ctx.state.create(call, None);

    let length = std::time::Duration::from_millis(5_000);
    let budget = SetupBudget::from_receipt(tokio::time::Instant::now(), length);
    super::reask_turn(&ctx, &call_ref, budget).await;

    let handed = recording.0.lock().unwrap().clone();
    assert_eq!(
        handed,
        [NewCallOrigin { generation: None, source: Some(source), home: None, peer: None }]
    );
    assert!(!ctx.state.contains(&call_ref), "the refused call ended");
}
