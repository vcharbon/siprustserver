//! The consult budget of a call not yet answered (ADR-0022 X1) is on its
//! record: the copy that takes the call over gives a failure consult what the
//! record says is left of the 5 s, not a budget of its own. The route took 3 s
//! in each cell, and the serving node dies either between two consults,
//! nothing in flight, or with a consult out, which the copy sends again
//! (ADR-0039). The lost consult's own time was on no record and comes off
//! nothing. The takeover lands well before the lost consult's answer deadline.
//!
//! Beyond the failover sweep: a slow decision engine's time, spent on one node
//! and counted on the other.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{
    CallDecisionEngine, CallDecisionError, CallFailureRequest, CallFailureResponse,
    CallReferRequest, CallReferResponse, CallTreatment, NewCallRequest, NewCallResponse,
    RouteDecision,
};
use failover_harness::{
    worker_ordinals, FailoverHarness, ProxySut, ReplicatedB2buaSut, WorkerHealth,
};
use scenario_harness::{Agent, ClientInvite};
use tokio::time::Instant;

use crate::departure_support::bring_up_deciding;
use crate::inflight_resend::{settle_to_one_cdr, split_mut, survivor_of, REPLICATE};

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";

const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";
const CAROL: &str = "127.0.0.1:5071";

/// What the engine takes to route a call.
const ROUTE_TOOK: Duration = Duration::from_secs(3);

const fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// Routes each call to bob after [`ROUTE_TOOK`] and answers the n-th failure
/// consult with a route to carol after the n-th of `failures`.
struct Paced {
    failures: Vec<Duration>,
    asked: Mutex<Vec<Instant>>,
}

impl Paced {
    /// When each failure consult was asked, on either node.
    fn asked(&self) -> Vec<Instant> {
        self.asked.lock().unwrap().clone()
    }
}

fn failover_route(port: u16) -> RouteDecision {
    let mut route = route_to("127.0.0.1", port);
    route.callback_context = Some("ctx".into());
    route
}

#[async_trait]
impl CallDecisionEngine for Paced {
    async fn new_call(&self, _req: NewCallRequest) -> Result<NewCallResponse, CallDecisionError> {
        tokio::time::sleep(ROUTE_TOOK).await;
        Ok(NewCallResponse::Route(failover_route(5070)))
    }

    async fn call_failure(
        &self,
        _req: CallFailureRequest,
    ) -> Result<CallFailureResponse, CallDecisionError> {
        let nth = {
            let mut asked = self.asked.lock().unwrap();
            asked.push(Instant::now());
            asked.len() - 1
        };
        tokio::time::sleep(self.failures[nth]).await;
        Ok(CallTreatment::Route(failover_route(5071)))
    }

    async fn call_refer(
        &self,
        _req: CallReferRequest,
    ) -> Result<CallReferResponse, CallDecisionError> {
        Err(CallDecisionError::Unavailable("no transfer here".into()))
    }
}

struct Cell {
    fh: FailoverHarness,
    engine: Arc<Paced>,
    alice: Agent,
    bob: Agent,
    carol: Agent,
    proxy: ProxySut,
    w_b1: ReplicatedB2buaSut,
    w_b2: ReplicatedB2buaSut,
    primary: String,
}

impl Cell {
    /// Alice's call, routed to bob, who has refused it: its first failure
    /// consult is asked.
    async fn refused_by_bob(name: &str, failures: Vec<Duration>) -> (Self, ClientInvite) {
        let engine = Arc::new(Paced { failures, asked: Mutex::default() });
        let mut fh = FailoverHarness::new(name, &["b1", "b2"]);
        let alice = fh.agent("alice", ALICE).await;
        let bob = fh.agent("bob", BOB).await;
        let carol = fh.agent("carol", CAROL).await;
        let (proxy, w_b1, w_b2) = bring_up_deciding(&mut fh, engine.clone()).await;
        let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
        call.expect(100).await;
        let mut uas = bob.receive("INVITE").await;
        let (primary, _) = worker_ordinals(uas.request());
        uas.respond(486, "Busy Here").await;
        bob.receive("ACK").await;
        (Self { fh, engine, alice, bob, carol, proxy, w_b1, w_b2, primary }, call)
    }

    /// The serving node dies and leaves the slice; its peer takes the call
    /// over. The call's reference.
    async fn primary_dies(&mut self) -> String {
        self.fh.advance(REPLICATE).await;
        let survivor = survivor_of(&self.primary, &self.w_b1, &self.w_b2);
        let call_ref = survivor.scan_one_backed_up(&self.primary).await;
        let call_ref = call_ref.expect("the call in setup replicated");
        let (primary, survivor) = split_mut(&self.primary, &mut self.w_b1, &mut self.w_b2);
        self.fh.mark(&self.primary, None, "crash", "the serving node dies");
        primary.crash();
        self.proxy.set_health(&self.primary, WorkerHealth::Dead);
        survivor.simulate_peer_removed(&self.primary);
        self.fh.advance(ms(300)).await;
        let survivor = survivor_of(&self.primary, &self.w_b1, &self.w_b2);
        assert!(survivor.serves(&call_ref), "the copy took the call over");
        call_ref
    }

    /// Alice's 503 reaches her `left` after the consult asked at `asked`.
    async fn cut_after(&self, mut call: ClientInvite, asked: Instant, left: Duration) {
        call.expect(503).await;
        let waited = asked.elapsed();
        assert!(waited >= left - ms(20), "cut at the time left, not before: {waited:?}");
        assert!(waited <= left + ms(100), "cut at the time left, not past it: {waited:?}");
    }

    /// The call is over on both nodes with one CDR.
    async fn over(self, name: &str, call_ref: &str) {
        let peers = [&self.alice, &self.bob, &self.carol];
        settle_to_one_cdr(&self.fh, &peers, &[&self.w_b1, &self.w_b2], call_ref).await;
        self.fh.assert_sip_rfc_clean(name);
        self.fh.tear_down().await;
    }
}

/// Route 3 s, first failure consult 1 s: carol rings, the node dies with
/// nothing in flight, and carol refuses. The copy's consult has the 1 s left,
/// so an answer at 1.2 s is not used.
#[tokio::test(start_paused = true)]
async fn a_takeover_between_two_consults_keeps_the_time_spent() {
    let name = "consult-budget-between-two";
    let (mut cell, mut call) = Cell::refused_by_bob(name, vec![ms(1_000), ms(1_200)]).await;
    let mut uas = cell.carol.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    let call_ref = cell.primary_dies().await;
    uas.respond(486, "Busy Here").await;
    cell.carol.receive_absorbing("ACK", &["INVITE"]).await;
    let asked = cell.engine.asked();
    assert_eq!(asked.len(), 2, "one consult on each node");
    cell.cut_after(call, asked[1], ms(1_000)).await;
    cell.over(name, &call_ref).await;
}

/// Route 3 s; the node dies with the first failure consult out. The copy
/// sends it again with the 2 s the record says are left: the lost one's own
/// time comes off nothing.
#[tokio::test(start_paused = true)]
async fn a_consult_sent_again_by_the_copy_has_the_time_its_record_left() {
    let name = "consult-budget-in-flight";
    let never = Duration::from_secs(600);
    let (mut cell, call) = Cell::refused_by_bob(name, vec![never, never]).await;
    assert_eq!(cell.engine.asked().len(), 1, "the consult left with bob's refusal");
    let call_ref = cell.primary_dies().await;
    let asked = cell.engine.asked();
    assert_eq!(asked.len(), 2, "the copy sent the lost consult again");
    cell.cut_after(call, asked[1], ms(2_000)).await;
    cell.over(name, &call_ref).await;
}
