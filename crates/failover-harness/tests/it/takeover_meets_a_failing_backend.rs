//! **A takeover whose routing backend fails on the backup.** A new call's
//! primary sends the caller its 100 and dies with its routing decision in
//! flight. The proxy reads it dead and tells the backup, whose stream confirms
//! the death (ADR-0047 D1). The backup takes the undecided call over and asks
//! the decision again inside the start bound (ADR-0070), sending its own 100
//! first: the caller hears two, the second explained by ADR-0055 §11. The
//! backend is down: the backup refuses the caller a bare 503 at once, so her
//! SBC can reroute, and dials no one.
//!
//! A copy of the INVITE that the proxy routes to the backup is not what
//! triggers this. Without a verdict, the backup drops a copy of an undecided
//! call (`cancel_and_retransmission_follow_a_live_hop.rs`) and settles the call
//! at the departure.
//!
//! ```text
//!   alice ─INVITE─▶ proxy ─▶ b1: call born, 100, decision asked
//!                            ✗ b1 killed ✗
//!   proxy reads b1 dead → tells b2: connect refused, takeover, 100, decision
//!   asked again; backend down → b2 ─bare 503─▶ alice; ACK; nothing dialled
//!   b1's endpoint leaves the slice: b2 writes the one CDR
//! ```
//!
//! Timing axes: the kill comes once the call's creation reached the backup, so
//! nothing is pending on the replication plane. The verdict comes at the kill,
//! and the 503 within [`FAST`] of it, inside the start bound from the INVITE's
//! receipt.
//!
//! Beyond the failover sweep: a backend that fails only at the node taking over.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use b2bua::decision::{
    CallDecisionEngine, CallDecisionError, CallFailureRequest, CallFailureResponse,
    CallReferRequest, CallReferResponse, NewCallRequest, NewCallResponse, ScriptedDecisionEngine,
};
use failover_harness::{total_cdrs_for, FailoverHarness, WorkerHealth};
use scenario_harness::callflow::OFFER_SDP;
use sip_message::header::HeaderName;

use crate::departure_support::{bring_up_deciding, call_id_placed_on, placed};
use crate::undecided_call_settled_on_departure::{dialled, rejections_to};

const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";

/// The call's primary, the worker its Call-ID is placed on.
const PRIMARY: &str = "b1";
/// How long the first routing decision takes: past the primary's death.
const FIRST_ANSWER: Duration = Duration::from_secs(60);
/// How soon after the verdict the caller's 503 arrives.
const FAST: Duration = Duration::from_millis(100);
/// The start bound at its default, counted from the INVITE's receipt.
const START_BOUND_MS: i64 = b2bua::config::B2buaConfig::DEFAULT_CALL_START_BOUND_MS;

/// Routes the first call to the callee after [`FIRST_ANSWER`]; every later
/// consult finds the backend down.
struct DownAfterTheFirst {
    route: ScriptedDecisionEngine,
    asked: AtomicUsize,
}

#[async_trait]
impl CallDecisionEngine for DownAfterTheFirst {
    async fn new_call(&self, req: NewCallRequest) -> Result<NewCallResponse, CallDecisionError> {
        if self.asked.fetch_add(1, Ordering::SeqCst) > 0 {
            return Err(CallDecisionError::Unavailable("backend down".into()));
        }
        tokio::time::sleep(FIRST_ANSWER).await;
        self.route.new_call(req).await
    }
    async fn call_failure(
        &self,
        _req: CallFailureRequest,
    ) -> Result<CallFailureResponse, CallDecisionError> {
        Err(CallDecisionError::Unavailable("backend down".into()))
    }
    async fn call_refer(
        &self,
        _req: CallReferRequest,
    ) -> Result<CallReferResponse, CallDecisionError> {
        Err(CallDecisionError::Unavailable("backend down".into()))
    }
}

/// The backup takes over an undecided call at the told verdict and asks
/// again. The backend fails, and the caller gets the bare 503 within
/// [`FAST`], inside the start bound.
#[tokio::test(start_paused = true)]
async fn a_takeover_whose_backend_fails_on_the_backup_draws_a_bare_503_at_once() {
    let name = "takeover-meets-a-failing-backend";
    let mut fh = FailoverHarness::new(name, &["b1", "b2"]);
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let route = ScriptedDecisionEngine::route_all_to("127.0.0.1", 5070);
    let engine = Arc::new(DownAfterTheFirst { route, asked: AtomicUsize::new(0) });
    let (proxy, mut w_b1, w_b2) = bring_up_deciding(&mut fh, engine.clone()).await;

    let received = fh.now_ms();
    let mut call = alice
        .invite(&bob)
        .with_sdp(OFFER_SDP)
        .with_call_id(call_id_placed_on(PRIMARY, "takeover-backend-down"))
        .through(proxy.addr())
        .send()
        .await;
    call.expect(100).await;
    let (pri_ord, call_ref) = placed(&fh, &w_b1, &w_b2).await;
    assert_eq!(pri_ord, PRIMARY);
    assert_eq!(engine.asked.load(Ordering::SeqCst), 1, "the primary asked the decision");

    fh.mark(PRIMARY, None, "crash", "its decision in flight");
    w_b1.crash();
    let killed = fh.now_ms();
    proxy.set_health(PRIMARY, WorkerHealth::Dead);
    let refused = call.expect(503).await;
    let took = fh.now_ms() - killed;
    assert!(took <= FAST.as_millis() as i64, "the 503 arrives {took} ms after the verdict");
    assert!(fh.now_ms() - received < START_BOUND_MS, "inside the start bound");
    assert_eq!(refused.reason(), "Service Unavailable");
    assert!(!refused.has(&HeaderName::Reason), "no Reason");
    assert!(!refused.has(&HeaderName::RetryAfter), "no Retry-After");
    assert_eq!(engine.asked.load(Ordering::SeqCst), 2, "the backup asked again");

    fh.mark(PRIMARY, None, "departure", "its endpoint leaves the slice");
    w_b2.simulate_peer_removed(PRIMARY);
    let released = fh
        .settle_terminal(async || w_b2.memory_clean() && !w_b2.holds_any_trace(&call_ref).await)
        .await;
    assert!(released, "nothing of the call is left live or stored");
    assert_eq!(total_cdrs_for(&[&w_b2], &call_ref), 1, "the backup writes the one CDR");
    fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    assert_eq!(rejections_to(&fh, &alice), 1, "one final");
    assert_eq!(dialled(&fh, &bob), 0, "the callee is never dialled");
    fh.assert_sip_rfc_clean(name);
    fh.tear_down().await;
    drop((w_b1, proxy));
}
