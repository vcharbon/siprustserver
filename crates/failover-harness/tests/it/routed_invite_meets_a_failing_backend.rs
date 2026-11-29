//! **A routed initial INVITE whose routing backend fails on the backup.** A
//! new call's primary dies with its routing decision in flight, the caller
//! having heard nothing. The proxy reads it dead, tells the backup, and routes
//! the caller's retransmission there. The backup's stream confirms the death
//! (ADR-0047 D1), and the backup takes the undecided call over and asks the
//! decision again inside the start bound (ADR-0070), its 100 first. The
//! backend is down: the backup refuses the caller a bare 503 at once, so her
//! SBC can reroute, and dials no one.
//!
//! ```text
//!   alice ─INVITE─▶ proxy ─▶ b1: call born, decision asked; alice hears nothing
//!                            ✗ b1 killed ✗
//!   proxy reads b1 dead → tells b2; alice ─INVITE (retransmission)─▶ proxy ─▶ b2
//!   b2: connect refused, takeover, 100, decision asked again; backend down
//!   b2 ─bare 503─▶ alice; ACK; nothing dialled; one CDR
//! ```
//!
//! Timing axes: the kill once the call's creation reached the backup, so
//! nothing is pending on the replication plane; the verdict and the
//! retransmission at the kill; the 503 within [`FAST`] of them, inside the
//! start bound from the INVITE's receipt.
//!
//! Beyond the failover sweep: a backend that fails only at the node taking over.

use std::collections::HashSet;
use std::net::SocketAddr;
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
use sip_message::parser::custom::CustomParser;
use sip_message::{Method, SipParser};

use crate::departure_support::{bring_up_deciding, call_id_placed_on, placed};
use crate::inflight_resend::last_request_sent;
use crate::undecided_call_settled_on_departure::dialled;

const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";

/// The call's primary, the worker its Call-ID is placed on.
const PRIMARY: &str = "b1";
/// How long the first routing decision takes: past the primary's death.
const FIRST_ANSWER: Duration = Duration::from_secs(60);
/// How soon after the verdict and the retransmission the caller's 503 arrives.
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

/// How many distinct 503 finals reached `to`, read by their To-tag: a
/// retransmission (RFC 3261 §17.2.1) counts once.
fn finals_to(fh: &FailoverHarness, to: SocketAddr) -> usize {
    fh.sip_entries()
        .iter()
        .filter(|e| e.to == to && e.opens_with("SIP/2.0 503"))
        .filter_map(|e| CustomParser::new().parse(&e.raw).ok())
        .map(|m| m.to().tag().map(str::to_string))
        .collect::<HashSet<_>>()
        .len()
}

/// The backup takes over an undecided call at the told verdict, the caller's
/// retransmission routed to it, and asks again; the backend fails, and the
/// caller gets the bare 503 within [`FAST`], inside the start bound.
#[tokio::test(start_paused = true)]
async fn a_routed_invite_whose_backend_fails_on_the_backup_draws_a_bare_503_at_once() {
    let name = "routed-invite-meets-a-failing-backend";
    let mut fh = FailoverHarness::new(name, &["b1", "b2"]);
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let route = ScriptedDecisionEngine::route_all_to("127.0.0.1", 5070);
    let engine = Arc::new(DownAfterTheFirst { route, asked: AtomicUsize::new(0) });
    let (proxy, mut w_b1, w_b2) = bring_up_deciding(&mut fh, engine.clone()).await;

    // ── the primary holds the call undecided; the caller hears nothing ──────
    let received = fh.now_ms();
    let mut call = alice
        .invite(&bob)
        .with_sdp(OFFER_SDP)
        .with_call_id(call_id_placed_on(PRIMARY, "routed-invite-backend-down"))
        .through(proxy.addr())
        .send()
        .await;
    fh.cut_signalling("alice", alice.addr());
    let (pri_ord, call_ref) = placed(&fh, &w_b1, &w_b2).await;
    assert_eq!(pri_ord, PRIMARY);
    assert_eq!(engine.asked.load(Ordering::SeqCst), 1, "the primary asked the decision");

    // ── the primary dies; the verdict and the retransmission reach the backup
    fh.mark(PRIMARY, None, "crash", "its decision in flight");
    w_b1.crash();
    let killed = fh.now_ms();
    proxy.set_health(PRIMARY, WorkerHealth::Dead);
    fh.restore_signalling("alice", alice.addr());
    let (wire, dst) = last_request_sent(&fh, alice.addr(), &Method::Invite);
    alice.try_send_datagram(&wire, dst).await.expect("the caller's re-send leaves");
    let refused = call.expect(503).await;
    let took = fh.now_ms() - killed;
    assert!(took <= FAST.as_millis() as i64, "the 503 arrives {took} ms after the verdict");
    assert!(fh.now_ms() - received < START_BOUND_MS, "inside the start bound");
    assert_eq!(refused.reason(), "Service Unavailable");
    assert!(!refused.has(&HeaderName::Reason), "no Reason");
    assert!(!refused.has(&HeaderName::RetryAfter), "no Retry-After");
    assert_eq!(engine.asked.load(Ordering::SeqCst), 2, "the backup asked again");
    let routed =
        fh.sip_entries().iter().any(|e| e.to == w_b2.sip_addr() && e.opens_with("INVITE "));
    assert!(routed, "the proxy routes the caller's retransmission to the backup");

    // ── the primary's endpoint leaves; the backup writes the one CDR ────────
    fh.mark(PRIMARY, None, "departure", "its endpoint leaves the slice");
    w_b2.simulate_peer_removed(PRIMARY);
    let released = fh
        .settle_terminal(async || w_b2.memory_clean() && !w_b2.holds_any_trace(&call_ref).await)
        .await;
    assert!(released, "nothing of the call is left live or stored");
    assert_eq!(total_cdrs_for(&[&w_b2], &call_ref), 1, "the backup writes the one CDR");
    fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    assert_eq!(finals_to(&fh, alice.addr()), 1, "one final, its copies retransmissions");
    assert_eq!(dialled(&fh, &bob), 0, "the callee is never dialled");
    fh.assert_sip_rfc_clean(name);
    drop((w_b1, proxy));
}
