//! What the departure cells share: a two-worker cluster behind the front
//! proxy whose routing decision takes a known time to answer and counts every
//! consult, the kill the peers are told of, and the call a node placed read
//! back from its backup.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use b2bua::decision::{
    CallDecisionEngine, CallDecisionError, CallFailureRequest, CallFailureResponse,
    CallReferRequest, CallReferResponse, NewCallOrigin, NewCallRequest, NewCallResponse,
};
use b2bua::limiter::NoopLimiter;
use failover_harness::{FailoverHarness, ProxySut, ReplicatedB2buaSut, WorkerHealth};

use scenario_harness::agent::{Agent, Inbound};
use sip_message::parser::custom::CustomParser;
use sip_message::{Method, SipMessage, SipParser, SipRequest};
use sip_proxy::strategies::rendezvous::{rendezvous_select, RendezvousCandidate};

use crate::inflight_resend::{bring_up, KILL_SETTLE};

pub(crate) const PROXY: &str = "127.0.0.1:5080";
pub(crate) const B1: &str = "127.0.0.1:5091";
pub(crate) const B2: &str = "127.0.0.1:5092";

/// The origin each new-call consult was handed, in the order the consults
/// arrived across every worker.
pub(crate) type HandedOrigins = Arc<Mutex<Vec<NewCallOrigin>>>;

/// A decision engine that answers a new call after `delay`, counting the
/// consults it receives across every worker it serves and keeping the origin
/// each was handed; the origin reaches `inner`.
pub(crate) struct CountedDecision {
    inner: Arc<dyn CallDecisionEngine>,
    delay: Duration,
    consults: Arc<AtomicUsize>,
    origins: HandedOrigins,
}

impl CountedDecision {
    /// `inner`'s answers after `delay`, and the counter of consults.
    pub(crate) fn counting(
        inner: Arc<dyn CallDecisionEngine>,
        delay: Duration,
    ) -> (Arc<dyn CallDecisionEngine>, Arc<AtomicUsize>) {
        let (engine, consults, _origins) = Self::counting_origins(inner, delay);
        (engine, consults)
    }

    /// [`counting`](Self::counting), and the origins the consults were
    /// handed.
    pub(crate) fn counting_origins(
        inner: Arc<dyn CallDecisionEngine>,
        delay: Duration,
    ) -> (Arc<dyn CallDecisionEngine>, Arc<AtomicUsize>, HandedOrigins) {
        let consults = Arc::new(AtomicUsize::new(0));
        let origins = HandedOrigins::default();
        let engine =
            Arc::new(Self { inner, delay, consults: consults.clone(), origins: origins.clone() });
        (engine, consults, origins)
    }

    /// One consult counted, then `delay` waited.
    async fn counted(&self) {
        self.consults.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(self.delay).await;
    }
}

#[async_trait]
impl CallDecisionEngine for CountedDecision {
    async fn new_call(&self, req: NewCallRequest) -> Result<NewCallResponse, CallDecisionError> {
        self.counted().await;
        self.inner.new_call(req).await
    }
    async fn new_call_under(
        &self,
        origin: NewCallOrigin,
        req: NewCallRequest,
    ) -> Result<NewCallResponse, CallDecisionError> {
        self.origins.lock().unwrap().push(origin.clone());
        self.counted().await;
        self.inner.new_call_under(origin, req).await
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

/// The proxy plus both workers on `decision`, ready at steady state; the
/// b-leg goes to the callee through the proxy.
pub(crate) async fn bring_up_deciding(
    fh: &mut FailoverHarness,
    decision: Arc<dyn CallDecisionEngine>,
) -> (ProxySut, ReplicatedB2buaSut, ReplicatedB2buaSut) {
    let proxy = spawn_front_proxy(fh).await;
    let (b1, b2) = spawn_workers_deciding(fh, decision).await;
    (proxy, b1, b2)
}

/// Both workers on `decision`, ready at steady state, behind the proxy already
/// up; the b-leg goes to the callee through it.
pub(crate) async fn spawn_workers_deciding(
    fh: &mut FailoverHarness,
    decision: Arc<dyn CallDecisionEngine>,
) -> (ReplicatedB2buaSut, ReplicatedB2buaSut) {
    let (rt, ob) = (("127.0.0.1", 5070), ("127.0.0.1", 5080));
    let noop = || Arc::new(NoopLimiter);
    let b1 =
        fh.spawn_worker_limited("b1", "b1", B1, &["b2"], rt, ob, decision.clone(), noop()).await;
    let b2 = fh.spawn_worker_limited("b2", "b2", B2, &["b1"], rt, ob, decision, noop()).await;
    fh.advance(Duration::from_millis(500)).await;
    assert!(b1.is_ready() && b2.is_ready(), "both workers ready at steady state");
    (b1, b2)
}

/// The front proxy over both workers.
pub(crate) async fn spawn_front_proxy(fh: &FailoverHarness) -> ProxySut {
    fh.spawn_proxy(PROXY, &[("b1", B1.parse().unwrap()), ("b2", B2.parse().unwrap())]).await
}

/// The front proxy over both workers, telling no dead verdict (ADR-0050 §3):
/// a dead worker's calls are taken over only by a message that reaches their
/// backup, the reactive path.
pub(crate) async fn spawn_reactive_proxy(fh: &FailoverHarness) -> ProxySut {
    let mut proxy = spawn_front_proxy(fh).await;
    proxy.tell_no_dead_verdict();
    proxy
}

/// [`bring_up`] behind a proxy telling no dead verdict: the reactive path.
pub(crate) async fn bring_up_reactive(
    fh: &mut FailoverHarness,
) -> (ProxySut, ReplicatedB2buaSut, ReplicatedB2buaSut) {
    let (mut proxy, b1, b2) = bring_up(fh).await;
    proxy.tell_no_dead_verdict();
    (proxy, b1, b2)
}

/// The call one worker placed, read back from the other's backup partition
/// once its first replica lands: the primary's ordinal and the `call_ref`.
pub(crate) async fn placed(
    fh: &FailoverHarness,
    b1: &ReplicatedB2buaSut,
    b2: &ReplicatedB2buaSut,
) -> (String, String) {
    for _ in 0..100 {
        if let Some(call_ref) = b2.scan_one_backed_up("b1").await {
            return ("b1".into(), call_ref);
        }
        if let Some(call_ref) = b1.scan_one_backed_up("b2").await {
            return ("b2".into(), call_ref);
        }
        fh.advance(Duration::from_millis(5)).await;
    }
    panic!("the call never reached its backup");
}

/// The kill the peers are told of: the node dies, the proxy's probe reads it
/// dead, and the orchestrator removes its endpoint, so the survivor parks it
/// and its departure sweep runs (ADR-0047). Returns the survivor's takeover
/// count before the kill.
pub(crate) async fn kill_announced(
    fh: &mut FailoverHarness,
    primary: &mut ReplicatedB2buaSut,
    survivor: &ReplicatedB2buaSut,
    pri_ord: &str,
    proxy: &ProxySut,
) -> u64 {
    fh.mark(pri_ord, None, "crash", "serving node down; its endpoint leaves the membership");
    let hydrated_before = survivor.metrics().repl_takeover_hydrated_total();
    primary.crash();
    proxy.set_health(pri_ord, WorkerHealth::Dead);
    survivor.simulate_peer_removed(pri_ord);
    fh.advance(KILL_SETTLE).await;
    hydrated_before
}

/// The primary dies and comes back empty after `away`, before the proxy or its
/// peer reads it dead: its backup takes nothing over, and it takes its own calls
/// back.
pub(crate) async fn restart_in_place(
    fh: &mut FailoverHarness,
    primary: &mut ReplicatedB2buaSut,
    survivor: &ReplicatedB2buaSut,
    pri_ord: &str,
    proxy: &ProxySut,
    callee: &Agent,
    away: Duration,
) {
    fh.mark(pri_ord, None, "restart", "the serving node restarts empty");
    primary.crash();
    fh.advance(away).await;
    back_in_place(fh, primary, survivor, pri_ord, proxy, callee).await;
}

/// [`restart_in_place`] of a primary [`lost_past_an_answer`].
pub(crate) async fn restart_in_place_past_an_answer(
    fh: &mut FailoverHarness,
    primary: &mut ReplicatedB2buaSut,
    survivor: &ReplicatedB2buaSut,
    pri_ord: &str,
    proxy: &ProxySut,
    callee: &Agent,
    answer: impl Future<Output = ()>,
) {
    lost_past_an_answer(fh, primary, pri_ord, callee, answer).await;
    fh.mark(pri_ord, None, "restart", "the serving node restarts empty");
    back_in_place(fh, primary, survivor, pri_ord, proxy, callee).await;
}

/// [`kill_announced`] of a primary [`lost_past_an_answer`], its death told once
/// the answer is lost.
pub(crate) async fn kill_announced_past_an_answer(
    fh: &mut FailoverHarness,
    primary: &mut ReplicatedB2buaSut,
    survivor: &ReplicatedB2buaSut,
    pri_ord: &str,
    proxy: &ProxySut,
    callee: &Agent,
    answer: impl Future<Output = ()>,
) -> u64 {
    lost_past_an_answer(fh, primary, pri_ord, callee, answer).await;
    kill_announced(fh, primary, survivor, pri_ord, proxy).await
}

/// The primary dies and `callee` sends `answer`, his 200: no node serves the
/// call until his copies of that 200 are T2 apart (RFC 3261 §13.3.1.4).
async fn lost_past_an_answer(
    fh: &mut FailoverHarness,
    primary: &mut ReplicatedB2buaSut,
    pri_ord: &str,
    callee: &Agent,
    answer: impl Future<Output = ()>,
) {
    fh.mark(pri_ord, None, "crash", "the serving node dies before its callee answers");
    primary.crash();
    fh.advance(Duration::from_millis(2_800)).await;
    answer.await;
    advance_repeating(fh, callee, Duration::from_millis(4_300)).await;
}

/// The crashed primary comes back empty and takes its own calls back.
async fn back_in_place(
    fh: &mut FailoverHarness,
    primary: &mut ReplicatedB2buaSut,
    survivor: &ReplicatedB2buaSut,
    pri_ord: &str,
    proxy: &ProxySut,
    callee: &Agent,
) {
    let address = primary.reboot().await;
    proxy.set_address(pri_ord, address);
    fh.note_worker_rebound(pri_ord, address);
    survivor.simulate_peer_added(pri_ord);
    while !primary.is_ready() {
        advance_repeating(fh, callee, REPEAT_STEP).await;
    }
    proxy.set_health(pri_ord, WorkerHealth::Alive);
}

const REPEAT_STEP: Duration = Duration::from_millis(100);

/// Run the clock for `span`, `party` repeating each final it holds no ACK of
/// (RFC 3261 §13.3.1.4).
pub(crate) async fn advance_repeating(fh: &FailoverHarness, party: &Agent, span: Duration) {
    let until = fh.now_ms() + span.as_millis() as i64;
    while fh.now_ms() < until {
        fh.advance(REPEAT_STEP).await;
        party.repeat_unacked_finals().await;
    }
}

/// The longest a worker leaves a callee whose INVITE is over T2 old, from the
/// copy it sends once it serves his call: his next 2xx is due within T2, and T1
/// more (ADR-0044 §4).
pub(crate) const LEFT_AT_LEAST: Duration = Duration::from_millis(4_500);

/// When the first `method` request `chosen` picks left for `to`, in ms on the
/// recording's clock.
pub(crate) fn first_sent_at(
    fh: &FailoverHarness,
    to: SocketAddr,
    method: &Method,
    chosen: impl Fn(&SipRequest) -> bool,
) -> Option<u64> {
    let parser = CustomParser::new();
    fh.sip_entries()
        .into_iter()
        .filter(|e| e.to == to)
        .find(|e| {
            matches!(parser.parse(&e.raw),
                Ok(SipMessage::Request(r)) if r.method() == method && chosen(&r))
        })
        .map(|e| e.sent_ms)
}

/// `party` holds nothing but provisionals, copies of the INVITE and keepalive
/// probes, which it answers.
pub(crate) async fn only_probed(party: &Agent) {
    while let Some(inbound) = party.take_queued_inbound().await {
        match inbound {
            Inbound::Response(r) => assert!(r.status() < 200, "a {} before the bound", r.status()),
            Inbound::Request(mut probe) if *probe.request().method() == Method::Options => {
                probe.respond(200, "OK").await;
            }
            Inbound::Request(copy) => {
                assert_eq!(*copy.request().method(), Method::Invite, "before the bound");
            }
        }
    }
}

pub(crate) struct Worker(&'static str);

impl RendezvousCandidate for Worker {
    fn id(&self) -> &str {
        self.0
    }
}

/// A Call-ID the front proxy places on `ordinal` while both workers are alive.
pub(crate) fn call_id_placed_on(ordinal: &str, label: &str) -> String {
    let workers = [Worker("b1"), Worker("b2")];
    (0..)
        .map(|i| format!("{label}-{i}@127.0.0.1"))
        .find(|cid| rendezvous_select(cid, &workers).is_some_and(|w| w.0 == ordinal))
        .expect("some Call-ID lands on each worker")
}
