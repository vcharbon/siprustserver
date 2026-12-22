//! An initial INVITE's start bound (ADR-0070) and setup budget (ADR-0022 X1)
//! count from its datagram's arrival at the worker's socket, the time it waited
//! in the inbound queue included: the previous hop's own timer runs since then
//! (RFC 3261 §17.1.1.2). An INVITE left in that queue past the start bound
//! draws the bare 503 of a refused new call, its only response, and dials no
//! one, an emergency one included.
//!
//! The transaction layer takes no datagram while the test holds it
//! ([`InboundPace::hold`]). The event-queue gate, which refuses a normal INVITE
//! behind such a queue first, is set out of reach.
//!
//! Every call here ends fully: a refused call with its CDR, an answered one
//! hung up by its caller.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use b2bua::admission::Class;
use b2bua::config::B2buaConfig;
use b2bua::decision::{
    CallDecisionEngine, CallDecisionError, CallFailureRequest, CallFailureResponse,
    CallReferRequest, CallReferResponse, NewCallRequest, NewCallResponse, ScriptedDecisionEngine,
};
use b2bua::new_calls::Refusal;
use b2bua::TurnProbes;
use b2bua_harness::{settle_until, B2buaScene, B2buaSut, InboundPace, Pace, RouterPace};
use call::TerminationCause;
use scenario_harness::callflow::{hangup, ANSWER_SDP, OFFER_SDP};
use scenario_harness::ClientInvite;
use sip_message::header::HeaderName;
use tokio::time::Instant;

/// The scene's b2bua node, whose router loop the pace holds.
const NODE: &str = "w0";
/// One hop on the harness network.
const TRANSIT: Duration = Duration::from_millis(100);
/// How far either side of its due instant the worker's final is read.
const MARGIN: Duration = Duration::from_millis(50);
/// The setup budget at its default.
const BUDGET: Duration = Duration::from_millis(5_000);
/// The start bound at its default.
const START_BOUND: Duration =
    Duration::from_millis(B2buaConfig::DEFAULT_CALL_START_BOUND_MS.unsigned_abs());
/// A wait in the inbound queue that leaves the turn a second to start.
const QUEUED: Duration = Duration::from_millis(3_000);
/// A wait in the inbound queue past the start bound.
const QUEUED_PAST: Duration = Duration::from_millis(4_100);
/// How long past the arrival a turn starts, inside the start bound and past
/// it. Either is inside the bound counted from the end of [`QUEUED`].
const STARTS_INSIDE: Duration = Duration::from_millis(3_900);
const STARTS_PAST: Duration = Duration::from_millis(4_100);
const _: () = assert!(STARTS_INSIDE.as_millis() < START_BOUND.as_millis());
const _: () = assert!(STARTS_PAST.as_millis() > START_BOUND.as_millis());
const _: () = assert!(QUEUED_PAST.as_millis() > START_BOUND.as_millis());

/// Routes each new call to bob after `answers_after`; counts what it was asked.
struct Counted {
    inner: ScriptedDecisionEngine,
    answers_after: Duration,
    asked: AtomicUsize,
}

#[async_trait]
impl CallDecisionEngine for Counted {
    async fn new_call(&self, req: NewCallRequest) -> Result<NewCallResponse, CallDecisionError> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(self.answers_after).await;
        self.inner.new_call(req).await
    }
    async fn call_failure(
        &self,
        req: CallFailureRequest,
    ) -> Result<CallFailureResponse, CallDecisionError> {
        self.inner.call_failure(req).await
    }
    async fn call_refer(
        &self,
        req: CallReferRequest,
    ) -> Result<CallReferResponse, CallDecisionError> {
        self.inner.call_refer(req).await
    }
}

/// A scene whose worker's inbound queue and router loop the test holds.
struct Held {
    s: B2buaScene,
    inbound: InboundPace,
    router: Arc<RouterPace>,
    engine: Arc<Counted>,
}

impl Held {
    async fn new(name: &str, answers_after: Duration) -> Self {
        let (inbound, router) = (InboundPace::new(), RouterPace::new());
        let (pace, probe) = (inbound.clone(), TurnProbes::new(router.clone()));
        let mut engine = None;
        let s = B2buaScene::with_b2bua(name, |bob_port| {
            let inner = ScriptedDecisionEngine::route_all_to("127.0.0.1", bob_port);
            let counted = Arc::new(Counted { inner, answers_after, asked: AtomicUsize::new(0) });
            engine = Some(counted.clone());
            B2buaSut::builder(counted)
                .inbound_pace(pace)
                .turn_probe(probe)
                .keep_terminated_calls()
                .tune(|c| c.event_queue_gate.refuse_delay_ms = 60_000)
        })
        .await;
        Self { s, inbound, router, engine: engine.expect("the engine was built") }
    }

    /// Alice's INVITE to bob, of `class`, left in the worker's inbound queue
    /// `queued` past its arrival, then taken: the call, and that arrival. She
    /// hears nothing meanwhile.
    async fn invite_queued(&self, class: Class, queued: Duration) -> (ClientInvite, Instant) {
        self.inbound.hold();
        let invite = self.s.alice.invite(&self.s.bob).with_sdp(OFFER_SDP);
        let invite = match class {
            Class::Emergency => invite.with_header("Resource-Priority", "esnet.0"),
            _ => invite,
        };
        let arrival = Instant::now() + TRANSIT;
        let call = invite.through(self.s.b2bua.addr).send().await;
        tokio::time::sleep_until(arrival + queued).await;
        assert_eq!(self.responses(), Vec::<String>::new(), "nothing while it waits");
        self.inbound.release();
        (call, arrival)
    }

    /// [`invite_queued`](Self::invite_queued) for [`QUEUED`], its turn then
    /// starting `starts` past the arrival, behind a wedged router.
    async fn invite_starting(&self, class: Class, starts: Duration) -> ClientInvite {
        self.router.set(NODE, Pace::Frozen);
        let (call, arrival) = self.invite_queued(class, QUEUED).await;
        tokio::time::sleep_until(arrival + starts).await;
        assert_eq!(self.responses(), Vec::<String>::new(), "no 100 before the turn starts");
        self.router.set(NODE, Pace::Free);
        call
    }

    /// The start lines of every response the worker sent alice.
    fn responses(&self) -> Vec<String> {
        let (from, to) = (self.s.b2bua.addr, self.s.alice.addr());
        self.s
            .h
            .wire_entries()
            .into_iter()
            .filter(|e| e.from == from && e.to == to && e.raw.starts_with(b"SIP/2.0 "))
            .map(|e| String::from_utf8_lossy(&e.raw).lines().next().unwrap_or_default().to_string())
            .collect()
    }

    fn asked(&self) -> usize {
        self.engine.asked.load(Ordering::SeqCst)
    }

    /// Bob answers `call`, alice ACKs and hangs up.
    async fn answered_and_hung_up(&self, call: &mut ClientInvite) {
        let mut uas = self.s.bob.receive("INVITE").await;
        uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
        call.expect(200).await;
        let mut dialog = call.ack().await;
        self.s.bob.receive("ACK").await;
        hangup(&mut dialog, &self.s.bob).await;
        settle_until(|| self.s.b2bua.cdr_records().len() == 1).await;
    }

    /// `call`, of `class`, is refused at its start bound: the bare 503 is the
    /// one response alice hears, no decision is asked, no one is dialled, and
    /// the call writes the CDR of a call no decision reached.
    async fn refused_at_its_start_bound(self, mut call: ClientInvite, class: Class) {
        self.s.h.advance(TRANSIT * 2).await;
        let responses = self.responses();
        assert_eq!(responses, ["SIP/2.0 503 Service Unavailable"], "the 503 alone, no 100");
        assert_bare(&call.expect(503).await);
        settle_until(|| self.s.b2bua.cdr_records().len() == 1).await;
        assert_eq!(self.asked(), 0, "no decision asked");
        assert!(self.s.bob.take_queued().await.is_none(), "no call dialled");

        let cdrs = self.s.b2bua.cdr_records();
        assert_eq!(cdrs[0].a_leg.call_id, call.call_id());
        assert!(cdrs[0].b_legs.is_empty(), "no b-leg: {:?}", cdrs[0]);
        let cause = cdrs[0].termination.as_ref().map(|t| t.cause);
        assert_eq!(cause, Some(TerminationCause::Admission));
        let counts = self.s.b2bua.new_calls();
        assert_eq!(counts.rejected(Refusal::StartBound, class), 1, "refused at its start bound");
        assert_eq!(counts.total(), 1, "counted once");
        let _ = self.s.finish().await;
    }
}

/// The 503 carries neither `Reason` nor `Retry-After`.
fn assert_bare(refused: &sip_message::SipResponse) {
    assert_eq!(refused.reason(), "Service Unavailable");
    assert!(!refused.has(&HeaderName::Reason), "no Reason");
    assert!(!refused.has(&HeaderName::RetryAfter), "no Retry-After");
}

#[tokio::test(start_paused = true)]
async fn an_invite_queued_past_its_start_bound_is_refused_unasked() {
    let held = Held::new("arrival-queued-past-the-bound", Duration::ZERO).await;
    let (call, _) = held.invite_queued(Class::Normal, QUEUED_PAST).await;
    held.refused_at_its_start_bound(call, Class::Normal).await;
}

#[tokio::test(start_paused = true)]
async fn an_emergency_invite_queued_past_its_start_bound_is_refused_unasked() {
    let held = Held::new("arrival-emergency-queued-past-the-bound", Duration::ZERO).await;
    let (call, _) = held.invite_queued(Class::Emergency, QUEUED_PAST).await;
    held.refused_at_its_start_bound(call, Class::Emergency).await;
}

/// Three seconds in the queue leave one: a turn that starts past it, though
/// the transaction is a second old, is refused.
#[tokio::test(start_paused = true)]
async fn a_turn_past_what_the_queue_left_of_its_start_bound_is_refused_unasked() {
    let held = Held::new("arrival-turn-past-the-rest", Duration::ZERO).await;
    let call = held.invite_starting(Class::Normal, STARTS_PAST).await;
    held.refused_at_its_start_bound(call, Class::Normal).await;
}

/// A turn that starts inside what the queue left serves its call.
#[tokio::test(start_paused = true)]
async fn a_turn_inside_what_the_queue_left_of_its_start_bound_serves_its_call() {
    let held = Held::new("arrival-turn-inside-the-rest", Duration::ZERO).await;
    let mut call = held.invite_starting(Class::Normal, STARTS_INSIDE).await;
    call.expect(100).await;
    held.answered_and_hung_up(&mut call).await;
    assert_eq!(held.asked(), 1);
    let counts = held.s.b2bua.new_calls();
    assert_eq!((counts.accepted(Class::Normal), counts.total()), (1, 1), "an accepted call");
    let _ = held.s.finish().await;
}

/// A backend that never answers: the 503 leaves at the setup budget counted
/// from the arrival, the three seconds in the queue included.
#[tokio::test(start_paused = true)]
async fn the_503_of_a_hung_backend_leaves_at_the_budget_from_the_arrival() {
    let held = Held::new("arrival-hung-backend", Duration::from_secs(60)).await;
    let (mut call, arrival) = held.invite_queued(Class::Normal, QUEUED).await;
    call.expect(100).await;
    tokio::time::sleep_until(arrival + BUDGET - MARGIN).await;
    assert_eq!(held.responses(), ["SIP/2.0 100 Trying"], "no final before the budget");
    held.s.h.advance(MARGIN * 2).await;
    let responses = held.responses();
    assert_eq!(responses, ["SIP/2.0 100 Trying", "SIP/2.0 503 Service Unavailable"]);
    assert_bare(&call.expect(503).await);
    settle_until(|| held.s.b2bua.cdr_records().len() == 1).await;
    assert_eq!(held.asked(), 1);
    assert!(held.s.bob.take_queued().await.is_none(), "no call dialled");
    let _ = held.s.finish().await;
}

/// The call's record states the arrival as its receipt, which a node taking
/// the call over undecided counts the start bound from (ADR-0070), and the
/// turn's instant as its creation.
#[tokio::test(start_paused = true)]
async fn the_record_states_the_arrival_as_the_invites_receipt() {
    let held = Held::new("arrival-on-the-record", Duration::ZERO).await;
    let (mut call, _) = held.invite_queued(Class::Normal, QUEUED).await;
    call.expect(100).await;
    held.answered_and_hung_up(&mut call).await;
    let ended = held.s.b2bua.terminated_calls();
    let waited = ended[0].created_at - ended[0].received_at;
    let queued = QUEUED.as_millis() as i64;
    assert!((queued - 2..=queued + 2).contains(&waited), "the queue time: {waited} ms");
    let _ = held.s.finish().await;
}
