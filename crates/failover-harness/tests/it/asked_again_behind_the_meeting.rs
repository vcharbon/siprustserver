//! **What a returned primary asks again, it asks once, of the met call.** The
//! primary restarts at its address and parks the calls it reads from its
//! partition; the backup writes one it still serves, behind that read. The
//! call awaits an answer from outside: a service's HTTP request is sent again
//! once, whether an event reaches the parked call first or its arming does,
//! and a routing decision the backup was given is not asked again (ADR-0045
//! item 12, ADR-0039). Sending it again changes no state of the call, so a
//! write of the backup that crosses the re-send ends nothing; the answer is a
//! change of state, and the service here gives it past the crossing (ADR-0055
//! §7).
//!
//! Timing axes: those of `event_ahead_of_the_meeting`; the service answers
//! [`SERVICE_TAKES`] after each request, past the primary's return.
//!
//! Beyond the failover sweep: a restart at the same address whose readiness
//! the proxy and the node read apart, counted at the outside service.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{
    CallDecisionEngine, CallDecisionError, CallFailureRequest, CallFailureResponse,
    CallReferRequest, CallReferResponse, NewCallRequest, NewCallResponse,
};
use failover_harness::{FailoverHarness, WorkerHealth};
use http_net::{HttpRequest, HttpResponse, HttpServerHandle, HttpService, HttpTransport};
use http_net_testkit::SimulatedHttpNetwork;
use scenario_harness::{Dialog, Inbound};
use sip_message::generators::InDialogMethod;
use tokio::sync::Notify;

use crate::departure_support::{bring_up_deciding, call_id_placed_on, kill_announced, placed};
use crate::event_ahead_of_the_meeting::{
    passes, restart, restarts, ALIVE, EVENT, READY, RING, WRITTEN,
};
use crate::inflight_resend::settle_to_one_cdr;
use crate::ringing_call_taken_over_on_departure::{
    depart, place_on, ring_deadline_decision, Callee, Cluster, Placed, ANSWER, OFFER,
};

const SERVICE_TAKES: Duration = Duration::from_secs(4);
/// How long a request waits for its answer.
const GIVEN_UP: Duration = Duration::from_secs(5);

/// The service's endpoint: counts its requests, the first answered `first`
/// later, any other [`SERVICE_TAKES`] later.
struct Slow {
    requests: Arc<AtomicUsize>,
    first: Duration,
}

#[async_trait]
impl HttpService for Slow {
    async fn handle(&self, _request: HttpRequest) -> HttpResponse {
        let asked_before = self.requests.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(if asked_before == 0 { self.first } else { SERVICE_TAKES }).await;
        HttpResponse::ok(b"answered".to_vec())
    }
}

/// A ringing call taken over by the backup, its service's endpoint counting.
struct Served {
    p: Placed,
    requests: Arc<AtomicUsize>,
    _endpoint: Box<dyn HttpServerHandle>,
}

impl Served {
    async fn ringing_at_the_backup(name: &str) -> Served {
        Served::by_a_service_answering_first_in(name, SERVICE_TAKES).await
    }

    async fn by_a_service_answering_first_in(name: &str, first: Duration) -> Served {
        let requests = Arc::new(AtomicUsize::new(0));
        let at: std::net::SocketAddr = "10.0.0.2:8080".parse().unwrap();
        let http = SimulatedHttpNetwork::new();
        let _endpoint =
            http.serve(at, Arc::new(Slow { requests: requests.clone(), first })).await.unwrap();
        let port = b2bua::AdaptationHttpPort::addressed(Arc::new(http.clone()), at, GIVEN_UP);
        let mut fh = FailoverHarness::new(name, &["b1", "b2"])
            .with_worker_services(crate::service_answer_deadline::awaiter_services)
            .with_worker_adaptation_http(port);
        let alice = fh.agent("alice", "127.0.0.1:5060").await;
        let bob = fh.agent("bob", "127.0.0.1:5070").await;
        let (proxy, w_b1, w_b2) = bring_up_deciding(&mut fh, ring_deadline_decision(RING)).await;
        let cluster = Cluster { fh, alice, bob, proxy, w_b1, w_b2 };
        let mut p = place_on(cluster, Callee::Ringing, RING, Some(OFFER)).await;
        depart(&mut p).await;
        Served { p, requests, _endpoint }
    }

    /// The callee answers, then makes the service ask: the caller's dialog.
    async fn answered_and_asked(&mut self) -> Dialog {
        let p = &mut self.p;
        p.at_bob.respond(200, "OK").with_sdp(ANSWER).await;
        p.ringing.expect(200).await;
        let dialog = p.ringing.ack().await;
        p.bob.receive("ACK").await;
        let mut callee = p.at_bob.dialog();
        let ask = callee.send_request(InDialogMethod::Info);
        ask.with_body("text/plain", b"http".to_vec()).send().await.expect(200).await;
        assert_eq!(self.requests.load(Ordering::SeqCst), 1, "the backup asks");
        dialog
    }

    /// From [`WRITTEN`] on: the caller's INFO at [`EVENT`] when `event`, the
    /// primary's readiness, the one request it sent again and its answer, and
    /// the end of both calls.
    async fn asked_once_more(mut self, mut dialog: Dialog, event: bool) {
        let p = &mut self.p;
        passes(ALIVE - WRITTEN).await;
        p.proxy.set_health("b1", WorkerHealth::Alive);
        passes(EVENT - ALIVE).await;
        assert!(p.w_b1.parks(&p.ringing_ref), "the primary holds the call unarmed");
        if event {
            info(p, &mut dialog).await;
        }
        passes(READY - EVENT).await;
        p.fh.flap_ready("b1");
        self.reads_its_answer(dialog).await;
    }

    /// The primary restarts `since` the service asked, and sends the request
    /// again as the backup, whose copy plays on, takes the caller's INFO; the
    /// proxy then reads the primary alive.
    async fn sent_again_as_the_backup_writes(&mut self, since: Duration) -> Dialog {
        let mut dialog = self.answered_and_asked().await;
        let p = &mut self.p;
        passes(since).await;
        restarts(p).await;
        passes(WRITTEN).await;
        info(p, &mut dialog).await;
        passes(READY - WRITTEN).await;
        assert!(p.w_b1.parks(&p.ringing_ref), "the primary holds the call unarmed");
        assert!(p.w_b2.serves(&p.ringing_ref), "the backup's copy plays on");
        p.fh.flap_ready("b1");
        info(p, &mut dialog).await;
        passes(ALIVE).await;
        p.proxy.set_health("b1", WorkerHealth::Alive);
        dialog
    }

    /// From the primary's one re-send on: its answer, and the end of both
    /// calls.
    async fn reads_its_answer(mut self, mut dialog: Dialog) {
        let p = &mut self.p;
        passes(SERVICE_TAKES + Duration::from_secs(1)).await;
        assert_eq!(self.requests.load(Ordering::SeqCst), 2, "the primary asks once");
        assert_eq!(told(p).await, ["ok"], "the service reads its answer, once");
        for dialog in [&mut dialog, &mut p.quiet] {
            let mut bye = dialog.bye().await;
            p.bob.receive_tolerating("BYE", &["OPTIONS"]).await.respond(200, "OK").await;
            bye.expect_tolerating(200, &["OPTIONS"]).await;
        }
        for call_ref in [&p.ringing_ref, &p.quiet_ref] {
            settle_to_one_cdr(&p.fh, &[&p.alice, &p.bob], &[&p.w_b1, &p.w_b2], call_ref).await;
        }
        self.p.fh.tear_down().await;
        drop(self.p.proxy);
    }
}

/// The caller's INFO on `dialog`, answered.
async fn info(p: &mut Placed, dialog: &mut Dialog) {
    let mut info = dialog.request(InDialogMethod::Info, None).await;
    p.bob.receive_tolerating("INFO", &["OPTIONS"]).await.respond(200, "OK").await;
    info.expect_tolerating(200, &["OPTIONS"]).await;
}

/// What the service told the caller, each request answered.
async fn told(p: &Placed) -> Vec<String> {
    let mut told = Vec::new();
    while let Some(inbound) = p.alice.take_queued_inbound().await {
        let Inbound::Request(mut txn) = inbound else { continue };
        if txn.request().method().as_str() == "INFO" {
            told.push(String::from_utf8_lossy(txn.request().body()).into_owned());
        }
        txn.respond(200, "OK").await;
    }
    told
}

/// The backup takes the answer and asks behind the primary's read; an event
/// reaches the parked call, whose turn takes both from the backup's copy.
#[tokio::test(start_paused = true)]
async fn a_request_taken_from_the_copy_ahead_of_the_arming_is_sent_again_once() {
    let mut s = Served::ringing_at_the_backup("request-taken-ahead-of-the-arming").await;
    restarts(&mut s.p).await;
    passes(WRITTEN).await;
    let dialog = s.answered_and_asked().await;
    s.asked_once_more(dialog, true).await;
}

/// The primary read the request with the call; the backup then writes the
/// call, and nothing reaches the primary before it arms it.
#[tokio::test(start_paused = true)]
async fn a_request_sent_again_at_the_arming_is_sent_once() {
    let mut s = Served::ringing_at_the_backup("request-sent-again-at-the-arming").await;
    let mut dialog = s.answered_and_asked().await;
    s.p.fh.advance(Duration::from_millis(200)).await;
    restarts(&mut s.p).await;
    passes(WRITTEN).await;
    info(&mut s.p, &mut dialog).await;
    s.asked_once_more(dialog, false).await;
}

/// The backup's copy, which wrote the call behind the primary's read, plays on
/// until a write of the primary covers it. The primary's endpoint reads ready
/// ahead of the proxy's next probe, so the caller's INFO still reaches the
/// backup as the primary arms the call: its write and the re-send cross on the
/// replication. The service answers the two requests over a second apart, and
/// the call goes on.
#[tokio::test(start_paused = true)]
async fn a_request_sent_again_as_the_backup_writes_ends_no_call() {
    let mut s = Served::ringing_at_the_backup("request-sent-again-as-the-backup-writes").await;
    let dialog = s.sent_again_as_the_backup_writes(Duration::from_millis(200)).await;
    s.reads_its_answer(dialog).await;
}

/// The first request draws no answer, and the backup, which sent it, stands
/// down on the primary's next write before it gives the answer up. The
/// service reads the answer to the primary's own request, due past the first
/// one's deadline.
#[tokio::test(start_paused = true)]
async fn a_request_sent_again_is_awaited_past_the_deadline_of_the_first() {
    let name = "request-sent-again-awaited-past-the-first";
    let mut s = Served::by_a_service_answering_first_in(name, Duration::from_secs(60)).await;
    let mut dialog = s.sent_again_as_the_backup_writes(Duration::from_secs(2)).await;
    let p = &mut s.p;
    info(p, &mut dialog).await;
    passes(ALIVE).await;
    assert!(!p.w_b2.serves(&p.ringing_ref), "the backup's copy stood down");
    s.reads_its_answer(dialog).await;
}

/// Routes to bob; each consult is answered once [`Notify`] says so.
struct Held {
    asked: Arc<AtomicUsize>,
    answer: Arc<Notify>,
}

#[async_trait]
impl CallDecisionEngine for Held {
    async fn new_call(&self, _req: NewCallRequest) -> Result<NewCallResponse, CallDecisionError> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        self.answer.notified().await;
        Ok(NewCallResponse::Route(route_to("127.0.0.1", 5070)))
    }

    async fn call_failure(
        &self,
        _req: CallFailureRequest,
    ) -> Result<CallFailureResponse, CallDecisionError> {
        Ok(CallFailureResponse::Relay { label: None })
    }

    async fn call_refer(
        &self,
        _req: CallReferRequest,
    ) -> Result<CallReferResponse, CallDecisionError> {
        Err(CallDecisionError::Unavailable("no transfer here".into()))
    }
}

/// The primary dies undecided and reads the call back undecided; the backup's
/// decision, and its INVITE to the callee, land behind that read.
#[tokio::test(start_paused = true)]
async fn a_decision_the_backup_was_given_is_not_asked_again() {
    let mut fh = FailoverHarness::new("decision-given-to-the-backup", &["b1", "b2"]);
    let alice = fh.agent("alice", "127.0.0.1:5060").await;
    let bob = fh.agent("bob", "127.0.0.1:5070").await;
    let (asked, answer) = (Arc::new(AtomicUsize::new(0)), Arc::new(Notify::new()));
    let engine = Arc::new(Held { asked: asked.clone(), answer: answer.clone() });
    let (proxy, mut w_b1, w_b2) = bring_up_deciding(&mut fh, engine).await;
    let call_id = call_id_placed_on("b1", "undecided");
    let invite = alice.invite(&bob).with_sdp(OFFER).identity(call_id, "undecided-tag");
    let mut call = invite.through(proxy.addr()).send().await;
    call.expect(100).await;
    let (_, call_ref) = placed(&fh, &w_b1, &w_b2).await;
    kill_announced(&mut fh, &mut w_b1, &w_b2, "b1", &proxy).await;
    fh.advance(Duration::from_millis(200)).await;
    assert_eq!(asked.load(Ordering::SeqCst), 2, "the backup asks the decision again");

    restart(&mut fh, &mut w_b1, &w_b2).await;
    passes(WRITTEN).await;
    answer.notify_waiters();
    let mut at_bob = bob.receive("INVITE").await;
    at_bob.respond(180, "Ringing").await;
    call.expect(180).await;
    passes(READY - WRITTEN).await;
    assert!(w_b1.parks(&call_ref), "the primary read the call and holds it unarmed");
    proxy.set_health("b1", WorkerHealth::Alive);
    fh.flap_ready("b1");
    passes(Duration::from_secs(1)).await;
    assert_eq!(asked.load(Ordering::SeqCst), 2, "the primary asks nothing");

    at_bob.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    settle_to_one_cdr(&fh, &[&alice, &bob], &[&w_b1, &w_b2], &call_ref).await;
    fh.tear_down().await;
    drop(proxy);
}
