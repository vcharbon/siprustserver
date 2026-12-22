//! One consult budget per call before its caller is answered (ADR-0022 X1): the
//! time the initial INVITE's turn took and the time each `/call/failure` chain
//! took come off the same 5 s, and a consult past them still gets 200 ms. The
//! caller behind her 100 waits for all of it (RFC 3261 §17.1.1.2), so a slow
//! decision backend is paid for once. What the callees take, silent or
//! ringing, comes off nothing.
//!
//! Every instant here is a literal: one hop is 100 ms, so an answer a callee
//! sends reaches the stack 100 ms later and what the stack then sends reaches
//! its peer 100 ms after that.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{
    CallDecisionEngine, CallDecisionError, CallFailureRequest, CallFailureResponse,
    CallReferRequest, CallReferResponse, CallTreatment, NewCallRequest, NewCallResponse,
    RejectDecision, RouteDecision,
};
use b2bua::limiter::LimiterEntry;
use b2bua_harness::limiter::doubles::{delay_admits_after, fail_open, refuse_on};
use b2bua_harness::{settle_until, B2buaSut, B2buaSutBuilder};
use call::TerminationCause;
use scenario_harness::callflow::{hangup, ANSWER_SDP, OFFER_SDP};
use scenario_harness::{Agent, ClientInvite, Harness};
use sip_message::header::HeaderName;
use tokio::time::Instant;

const ALICE: &str = "127.0.0.1:5060";
const BOB: u16 = 5070;
const CAROL: u16 = 5071;
const DAVE: u16 = 5072;
const B2BUA: &str = "127.0.0.1:5080";

/// How far either side of its due instant a message is read.
const EDGE: Duration = Duration::from_millis(40);
/// Past the end of a silent hop's INVITE transaction: Timer B, 64·T1 from the
/// send, then the give-up's 64·T1 hold (RFC 3261 §17.1.1.2).
const SILENT_TXN_OVER: Duration = Duration::from_secs(70);

const fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// An engine routing each call to bob after `route`, and answering the n-th
/// failure consult as the n-th of `failures` states, the last one repeated.
struct Paced {
    route: Duration,
    failures: Vec<(Duration, CallTreatment)>,
    asked: Mutex<Vec<Instant>>,
}

impl Paced {
    fn new(route: Duration, failures: Vec<(Duration, CallTreatment)>) -> Arc<Self> {
        Arc::new(Self { route, failures, asked: Mutex::default() })
    }

    /// When each failure consult was asked.
    fn asked(&self) -> Vec<Instant> {
        self.asked.lock().unwrap().clone()
    }
}

#[async_trait]
impl CallDecisionEngine for Paced {
    async fn new_call(&self, _req: NewCallRequest) -> Result<NewCallResponse, CallDecisionError> {
        tokio::time::sleep(self.route).await;
        Ok(NewCallResponse::Route(failover_route(BOB)))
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
        let (after, treatment) = self.failures[nth.min(self.failures.len() - 1)].clone();
        tokio::time::sleep(after).await;
        Ok(treatment)
    }

    async fn call_refer(
        &self,
        _req: CallReferRequest,
    ) -> Result<CallReferResponse, CallDecisionError> {
        Err(CallDecisionError::Unavailable("no transfer here".into()))
    }
}

/// A route to `port` whose failure is consulted on.
fn failover_route(port: u16) -> RouteDecision {
    let mut route = route_to("127.0.0.1", port);
    route.callback_context = Some("ctx".into());
    route
}

fn to(port: u16) -> CallTreatment {
    CallTreatment::Route(failover_route(port))
}

/// A route to carol under the limiter entry the scenes refuse.
fn to_carol_capped() -> CallTreatment {
    let mut route = failover_route(CAROL);
    route.call_limiter = vec![LimiterEntry { id: "cap".into(), limit: 1 }];
    CallTreatment::Route(route)
}

struct Scene {
    h: Harness,
    engine: Arc<Paced>,
    alice: Agent,
    bob: Agent,
    carol: Agent,
    dave: Agent,
    b2bua: B2buaSut,
}

impl Scene {
    async fn new(name: &str, engine: Arc<Paced>) -> Self {
        Self::built(name, engine, |b2bua| b2bua).await
    }

    async fn built(
        name: &str,
        engine: Arc<Paced>,
        build: impl FnOnce(B2buaSutBuilder) -> B2buaSutBuilder,
    ) -> Self {
        let h = Harness::new(name);
        let alice = h.agent("alice", ALICE).await;
        let bob = h.agent("bob", &format!("127.0.0.1:{BOB}")).await;
        let carol = h.agent("carol", &format!("127.0.0.1:{CAROL}")).await;
        let dave = h.agent("dave", &format!("127.0.0.1:{DAVE}")).await;
        let b2bua = build(B2buaSut::builder(engine.clone())).start(&h, "b2bua", B2BUA).await;
        Self { h, engine, alice, bob, carol, dave, b2bua }
    }

    /// Alice calls and hears her 100: her INVITE, and when she sent it.
    async fn alice_calls(&self) -> (ClientInvite, Instant) {
        let sent = Instant::now();
        let mut call =
            self.alice.invite(&self.bob).with_sdp(OFFER_SDP).through(self.b2bua.addr).send().await;
        call.expect(100).await;
        (call, sent)
    }

    /// Nothing has reached alice just before `at`; her bare 503 comes then.
    async fn bare_503_at(&self, call: &mut ClientInvite, at: Instant) {
        tokio::time::sleep_until(at - EDGE).await;
        assert!(self.alice.take_queued().await.is_none(), "nothing before the 503 is due");
        self.h.advance(EDGE * 2).await;
        let resp = self.alice_final(call).await;
        assert_eq!(resp.reason(), "Service Unavailable");
        assert!(!resp.has(&HeaderName::Reason), "no Reason");
        assert!(!resp.has(&HeaderName::RetryAfter), "no Retry-After");
    }

    /// The 503 already on alice's socket: no clock runs for it.
    async fn alice_final(&self, call: &mut ClientInvite) -> sip_message::SipResponse {
        let before = Instant::now();
        let resp = call.expect(503).await;
        assert_eq!(before.elapsed(), Duration::ZERO, "the 503 was already there");
        resp
    }

    /// `callee` is dialled at `at`, answers, and alice hangs up.
    async fn connected_at(&self, mut call: ClientInvite, callee: &Agent, at: Instant) {
        tokio::time::sleep_until(at - EDGE).await;
        assert!(callee.take_queued().await.is_none(), "not dialled before the answer");
        let mut uas = callee.receive("INVITE").await;
        assert!(Instant::now() <= at + EDGE, "dialled as the answer lands");
        uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
        call.expect(200).await;
        let mut dialog = call.ack().await;
        callee.receive("ACK").await;
        hangup(&mut dialog, callee).await;
    }

    /// One CDR under `cause`, every leg reaped, a clean audit.
    async fn over(self, cause: TerminationCause) {
        settle_until(|| self.b2bua.is_reaped() && !self.b2bua.cdr_records().is_empty()).await;
        self.b2bua.assert_fully_reaped();
        let cdrs = self.b2bua.cdr_records();
        assert_eq!(cdrs.len(), 1, "exactly one CDR");
        assert_eq!(cdrs[0].termination.as_ref().map(|t| t.cause), Some(cause));
        let _ = self.h.finish().await;
    }
}

/// `callee` refuses the INVITE it is sent; when its 486 left.
async fn refuses(callee: &Agent) -> Instant {
    let mut uas = callee.receive("INVITE").await;
    let at = Instant::now();
    uas.respond(486, "Busy Here").await;
    callee.receive("ACK").await;
    at
}

/// The route comes at 4.9 s and bob stays silent for 5 s: a backend as slow on
/// the failure consult has 200 ms left, not a deadline of its own per consult.
#[tokio::test(start_paused = true)]
async fn a_backend_slow_on_every_consult_is_waited_for_once() {
    let engine = Paced::new(ms(4_900), vec![(ms(4_900), to_carol_capped())]);
    let s = Scene::built("consult-budget-slow-backend", engine, |b| {
        b.limiter(refuse_on("cap", fail_open()))
    })
    .await;
    let (mut call, sent) = s.alice_calls().await;
    let _silent = s.bob.receive("INVITE").await;
    s.bare_503_at(&mut call, sent + ms(10_300)).await;
    assert_eq!(s.engine.asked().len(), 1, "the consult cut ends the chain");
    s.h.advance(SILENT_TXN_OVER).await;
    s.over(TerminationCause::Admission).await;
}

/// The worst chain of a spent budget: six consults each answered just inside
/// its 200 ms, every route refused by a limiter as late as an admit may be.
/// Each consult keeps its floor, no answer is read as lost, and the caller has
/// her 503 inside 12.7 s of her 100.
#[tokio::test(start_paused = true)]
async fn a_spent_budget_still_runs_the_whole_chain_of_refused_routes() {
    let engine = Paced::new(ms(4_900), vec![(ms(190), to_carol_capped())]);
    let s = Scene::built("consult-budget-worst-chain", engine, |b| {
        b.limiter(delay_admits_after(0, ms(240), refuse_on("cap", fail_open())))
    })
    .await;
    let (mut call, sent) = s.alice_calls().await;
    let _silent = s.bob.receive("INVITE").await;
    s.bare_503_at(&mut call, sent + ms(12_680)).await;
    assert_eq!(s.engine.asked().len(), 6, "the chain ran to its depth");
    s.h.advance(SILENT_TXN_OVER).await;
    s.over(TerminationCause::Admission).await;
}

/// The route took 1 s: the failure consult has the 4 s left, and an answer
/// inside them is used.
#[tokio::test(start_paused = true)]
async fn a_failure_consult_answered_inside_the_time_left_is_used() {
    let engine = Paced::new(ms(1_000), vec![(ms(3_900), to(CAROL))]);
    let s = Scene::new("consult-budget-time-left-used", engine).await;
    let (call, _) = s.alice_calls().await;
    let refused = refuses(&s.bob).await;
    s.connected_at(call, &s.carol, refused + ms(4_100)).await;
    s.over(TerminationCause::RemoteBye).await;
}

/// The route took 1 s: the failure consult is cut at the 4 s left.
#[tokio::test(start_paused = true)]
async fn a_failure_consult_is_cut_at_the_time_left() {
    let engine = Paced::new(ms(1_000), vec![(ms(4_100), to(CAROL))]);
    let s = Scene::new("consult-budget-time-left-cut", engine).await;
    let (mut call, _) = s.alice_calls().await;
    let refused = refuses(&s.bob).await;
    s.bare_503_at(&mut call, refused + ms(4_200)).await;
    s.over(TerminationCause::Admission).await;
}

/// The route took 1 s, the first failure consult 1.9 s, its route refused by
/// the limiter at once: the consult the refusal raises has the 2.1 s left, cut
/// 200 ms ahead of its answer.
#[tokio::test(start_paused = true)]
async fn a_chain_s_second_consult_is_cut_at_what_its_first_left() {
    let failures = vec![(ms(1_900), to_carol_capped()), (ms(2_300), to(DAVE))];
    let engine = Paced::new(ms(1_000), failures);
    let s = Scene::built("consult-budget-chain-shares", engine, |b| {
        b.limiter(refuse_on("cap", fail_open()))
    })
    .await;
    let (mut call, _) = s.alice_calls().await;
    let refused = refuses(&s.bob).await;
    s.bare_503_at(&mut call, refused + ms(4_200)).await;
    assert_eq!(s.engine.asked().len(), 2, "the refused route is consulted on once");
    s.over(TerminationCause::Admission).await;
}

/// The route took 4.9 s: an answer at 150 ms is inside the floor and used.
#[tokio::test(start_paused = true)]
async fn an_answer_inside_the_floor_of_a_spent_budget_is_used() {
    let engine = Paced::new(ms(4_900), vec![(ms(150), to(CAROL))]);
    let s = Scene::new("consult-budget-floor-used", engine).await;
    let (call, _) = s.alice_calls().await;
    let refused = refuses(&s.bob).await;
    s.connected_at(call, &s.carol, refused + ms(350)).await;
    s.over(TerminationCause::RemoteBye).await;
}

/// The route took 4.9 s: an answer at 250 ms is past the floor, its consult
/// cut at 200 ms.
#[tokio::test(start_paused = true)]
async fn an_answer_past_the_floor_of_a_spent_budget_is_not_used() {
    let engine = Paced::new(ms(4_900), vec![(ms(250), to(CAROL))]);
    let s = Scene::new("consult-budget-floor-cut", engine).await;
    let (mut call, _) = s.alice_calls().await;
    let refused = refuses(&s.bob).await;
    s.bare_503_at(&mut call, refused + ms(400)).await;
    s.over(TerminationCause::Admission).await;
}

/// The route took 1 s, bob's failure consult 1 s; carol then rings for 60 s
/// and refuses. When her 486 left, and alice's call.
async fn carol_rings_a_minute_then_refuses(s: &Scene) -> (ClientInvite, Instant) {
    let (mut call, _) = s.alice_calls().await;
    refuses(&s.bob).await;
    let mut uas = s.carol.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    s.h.advance(Duration::from_secs(60)).await;
    let refused = Instant::now();
    uas.respond(486, "Busy Here").await;
    s.carol.receive("ACK").await;
    (call, refused)
}

/// A minute of ringing takes nothing off the 3 s the two consults before it
/// left: an answer inside them is used.
#[tokio::test(start_paused = true)]
async fn ringing_between_two_failures_spends_nothing() {
    let engine = Paced::new(ms(1_000), vec![(ms(1_000), to(CAROL)), (ms(2_900), to(DAVE))]);
    let s = Scene::new("consult-budget-ringing-used", engine).await;
    let (call, refused) = carol_rings_a_minute_then_refuses(&s).await;
    s.connected_at(call, &s.dave, refused + ms(3_100)).await;
    s.over(TerminationCause::RemoteBye).await;
}

/// The second failure consult is cut at the 3 s the route's and the first
/// failure's consults left.
#[tokio::test(start_paused = true)]
async fn each_failure_consult_spends_what_the_next_one_gets() {
    let engine = Paced::new(ms(1_000), vec![(ms(1_000), to(CAROL)), (ms(3_100), to(DAVE))]);
    let s = Scene::new("consult-budget-ringing-cut", engine).await;
    let (mut call, refused) = carol_rings_a_minute_then_refuses(&s).await;
    s.bare_503_at(&mut call, refused + ms(3_200)).await;
    s.over(TerminationCause::Admission).await;
}

/// A service that raises a failure consult 2 s after its call is routed.
mod late_asker {
    use b2bua::rules::{
        Match, RuleAction, RuleCall, RuleContext, RuleDefinition, RuleHandleResult, ServiceSeed,
        TimerDelay,
    };
    use b2bua::{define_service, sm_rule};
    use call::{TimerKey, TimerType};

    const ASK: TimerType = TimerType::service(LATE_ASKER, "ask");

    define_service! {
        id: "late-asker",
        machine: LATE_ASKER,
        states: AskerState { Waiting, Asked },
        init: |_call: &RuleCall| {
            Some(ServiceSeed::new(AskerState::Waiting.label()).with_actions(vec![
                RuleAction::arm(TimerKey::call(ASK), TimerDelay::secs(2)),
            ]))
        },
        rules: [ ask() ],
    }

    fn ask() -> RuleDefinition {
        sm_rule! {
            id: "late-asker-ask",
            machine: LATE_ASKER,
            active: [ AskerState::Waiting ],
            transitions: [ AskerState::Waiting => AskerState::Asked ],
            effects: [],
            matcher: Match::timer().timer_type(ASK),
            handle: |_ctx: &RuleContext| {
                Some(RuleHandleResult::new(vec![
                    RuleAction::FailureAsyncHttp {
                        request: serde_json::json!({
                            "callback_context": "ctx",
                            "origin": "external",
                            "sip_code": 500,
                        }),
                    },
                    RuleAction::SetState { machine: LATE_ASKER, to: AskerState::Asked.label() },
                ]))
            },
        }
    }
}

/// A caller already answered waits behind no 100: a consult raised on her call
/// has the whole 5 s, whatever its route took. The reject answered at 4.5 s
/// is what ends the call.
#[tokio::test(start_paused = true)]
async fn an_answered_call_s_failure_consult_has_the_whole_deadline() {
    let reject = CallTreatment::Reject(RejectDecision {
        failed_peer_headers: Default::default(),
        reject_code: 486,
        reject_reason: Some("Busy Here".into()),
        update_headers: None,
        service_ext: Default::default(),
        label: None,
    });
    let engine = Paced::new(ms(3_000), vec![(ms(4_500), reject)]);
    let s = Scene::built("consult-budget-answered", engine, |b| {
        b.services(vec![late_asker::service_def()])
    })
    .await;
    let (mut call, _) = s.alice_calls().await;
    s.bob.receive("INVITE").await.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    call.expect(200).await;
    let _dialog = call.ack().await;
    s.bob.receive("ACK").await;
    s.h.advance(ms(2_000)).await;
    let asked = s.engine.asked()[0];
    tokio::time::sleep_until(asked + ms(4_400)).await;
    assert!(s.alice.take_queued().await.is_none(), "the call is up until the answer");
    s.alice.receive("BYE").await.respond(200, "OK").await;
    s.bob.receive("BYE").await.respond(200, "OK").await;
    s.over(TerminationCause::DecisionReject).await;
}
