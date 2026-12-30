//! The router panics as it takes one event in, before any turn of the event's
//! call has it (ADR-0051 §5). A SIP datagram is then a datagram the network
//! lost: its peer sends it again (RFC 3261 §17.1.1.2, §17.1.2.2, §13.3.1.4)
//! and the call goes on. Over a connection only a 2xx to an INVITE and a
//! reliable provisional are sent again; its peer gives any other up. A new INVITE is answered the bare 503 instead
//! (ADR-0022). The report of a CANCEL goes to its turn all the same. Any other
//! event nobody sends again ends its call, as a panicked turn does (ADR-0020
//! X6). The node serves on in every case.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use b2bua::turn_probe::{Hold, SharedStep, TurnMark, TurnPoint, TurnProbe};
use b2bua::{CallEvent, TurnProbes};
use b2bua_harness::{settle_until, B2buaScene, B2buaSut};
use scenario_harness::callflow::{ANSWER_SDP, OFFER_SDP};
use scenario_harness::{Harness, SIMULATED_TRANSIT_DELAY_MS};
use sip_message::generators::InDialogMethod;
use sip_message::{Method, SipMessage, SipRequest, SipResponse};
use tokio::sync::Notify;
use tokio::time::Instant;

use crate::common::failover_scene::{assert_bare_503, ANSWERED_WITHIN};

/// Timers B and F of a client transaction, 64·T1 (RFC 3261 §17.1.1.2,
/// §17.1.2.2).
const TIMER_F: Duration = Duration::from_secs(32);
const T1: Duration = Duration::from_millis(500);
/// Past the hold of an answered non-INVITE request (Timer K, RFC 3261
/// §17.1.2.2).
const PAST_TIMER_K: Duration = Duration::from_secs(6);
const AHEAD_OF_THE_KEEPALIVE: Duration = Duration::from_secs(25);
/// Past the second copy of a message sent again on T1 (RFC 3261 §17.1.2.2).
const PAST_A_COPY: Duration = Duration::from_secs(1);

/// Past the transit and the turn of a request.
const TURN: Duration = Duration::from_millis(150);
/// Past the 100 the layer sends an INVITE whose turn waits (RFC 3261 §17.2.1),
/// ahead of which nothing is CANCELled (§9.1).
const PAST_HER_100: Duration = Duration::from_millis(450);

/// Panics as the router takes in each of the next `left` events `picks`
/// names.
struct PanicsOn {
    picks: fn(&CallEvent) -> bool,
    left: AtomicUsize,
    /// The call of the last turn.
    call_ref: Mutex<String>,
}

impl PanicsOn {
    fn picking(picks: fn(&CallEvent) -> bool) -> Arc<Self> {
        Arc::new(Self { picks, left: AtomicUsize::new(0), call_ref: Mutex::default() })
    }

    fn arm(&self, events: usize) {
        self.left.store(events, Ordering::SeqCst);
    }
}

impl TurnProbe for PanicsOn {
    fn reached(&self, mark: &TurnMark<'_>) -> Option<Hold> {
        *self.call_ref.lock().expect("no test holds it") = mark.call_ref.to_string();
        None
    }

    fn shared_step(&self, _node: &str, step: SharedStep<'_>) {
        let SharedStep::Event(event) = step else { return };
        let one_less = |left: usize| left.checked_sub(1);
        let picked = (self.picks)(event)
            && self.left.fetch_update(Ordering::SeqCst, Ordering::SeqCst, one_less).is_ok();
        assert!(!picked, "probe: panic as an event is taken in");
    }
}

fn request(event: &CallEvent) -> Option<&SipRequest> {
    let CallEvent::Sip { message, .. } = event else { return None };
    match message.as_ref() {
        SipMessage::Request(req) => Some(req),
        SipMessage::Response(_) => None,
    }
}

fn response(event: &CallEvent) -> Option<&SipResponse> {
    let CallEvent::Sip { message, .. } = event else { return None };
    match message.as_ref() {
        SipMessage::Request(_) => None,
        SipMessage::Response(resp) => Some(resp),
    }
}

fn asks(event: &CallEvent, method: Method) -> bool {
    request(event).is_some_and(|req| *req.method() == method)
}

fn answers(event: &CallEvent, method: Method, status: u16) -> bool {
    response(event).is_some_and(|r| *r.cseq().method() == method && r.status() == status)
}

fn a_new_invite(event: &CallEvent) -> bool {
    request(event).is_some_and(|r| *r.method() == Method::Invite && r.to().tag().is_none())
}

fn a_reinvite(event: &CallEvent) -> bool {
    request(event).is_some_and(|r| *r.method() == Method::Invite && r.to().tag().is_some())
}

/// A scene whose worker panics on what `picks` names once the returned probe
/// is armed.
async fn panicking_on(name: &str, picks: fn(&CallEvent) -> bool) -> (B2buaScene, Arc<PanicsOn>) {
    panicking_over(Harness::new(name), picks).await
}

/// [`panicking_on`], what the worker panics on sent again hop by hop, which
/// nothing is over a connection.
async fn panicking_on_a_copy(
    name: &str,
    picks: fn(&CallEvent) -> bool,
) -> (B2buaScene, Arc<PanicsOn>) {
    panicking_over(Harness::with_hop_resends(name, SIMULATED_TRANSIT_DELAY_MS), picks).await
}

async fn panicking_over(h: Harness, picks: fn(&CallEvent) -> bool) -> (B2buaScene, Arc<PanicsOn>) {
    let probe = PanicsOn::picking(picks);
    let probes = TurnProbes::new(probe.clone());
    let s = B2buaScene::on_harness(h, |bob_port| {
        B2buaSut::route_all_to("127.0.0.1", bob_port).turn_probe(probes)
    })
    .await;
    s.b2bua.expect_handler_panics();
    (s, probe)
}

/// The router caught `panics` panics and serves on: another call runs whole.
async fn assert_serves_on(s: &B2buaScene, panics: u64) {
    assert_eq!(s.b2bua.core().loops().ended(), None, "the router loop runs on");
    assert_eq!(s.b2bua.metrics().handler_panics_total(), panics, "each panic counted once");
    let mut dialog = s.establish().await;
    s.hangup(&mut dialog).await;
}

/// The one call so far ended by the panic: reaped at once, one CDR naming it.
async fn assert_ended_by_the_panic(s: &B2buaScene) {
    settle_until(|| s.b2bua.is_reaped()).await;
    assert!(s.b2bua.is_reaped(), "the call is released");
    let cdrs = s.b2bua.cdr_records();
    assert_eq!(cdrs.len(), 1, "one CDR: {cdrs:?}");
    let reasons: Vec<_> = cdrs[0].events.iter().filter_map(|e| e.reason.as_deref()).collect();
    assert!(reasons.contains(&"handler-panic"), "the CDR names the panic: {reasons:?}");
}

/// No verdict was sent on the one call so far, which ended with one CDR.
fn assert_ended_by_its_parties(s: &B2buaScene) {
    assert_eq!(s.b2bua.metrics().reaper_verdicts_total(), 0, "no verdict on the call");
    assert_eq!(s.b2bua.cdr_records().len(), 1, "one CDR");
}

/// alice's INVITE is answered the bare 503 at once, and no call is born.
#[tokio::test(start_paused = true)]
async fn a_new_invite_is_refused_at_once() {
    let (s, probe) = panicking_on("ingress-new-invite", a_new_invite).await;
    probe.arm(1);
    let sent = Instant::now();
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER_SDP).through(s.b2bua.addr).send().await;
    let (resp, _) = call.try_expect_final(503).await.expect("alice is answered 503");
    assert_bare_503(&resp);
    let waited = sent.elapsed();
    assert!(waited <= ANSWERED_WITHIN, "alice's 503 is at once: {waited:?}");
    assert!(s.b2bua.cdr_records().is_empty(), "no call was born");
    s.b2bua.assert_fully_reaped();
    assert_serves_on(&s, 1).await;
    let _ = s.finish().await;
}

/// The first copy of alice's BYE is lost; the next ends the call.
#[tokio::test(start_paused = true)]
async fn a_bye_is_served_on_its_retransmission() {
    let (s, probe) = panicking_on_a_copy("ingress-bye", |e| asks(e, Method::Bye)).await;
    let mut dialog = s.establish().await;
    probe.arm(1);
    let mut bye = dialog.bye().await;
    s.h.advance(PAST_A_COPY).await;
    s.alice.repeat_unanswered_requests().await;
    bye.try_expect(200).await.expect("alice's BYE is answered");
    s.bob.receive("BYE").await.respond(200, "OK").await;
    settle_until(|| s.b2bua.is_reaped()).await;
    assert_ended_by_its_parties(&s);
    assert_serves_on(&s, 1).await;
    let _ = s.finish().await;
}

/// The first copy of alice's re-INVITE is lost; the next is relayed.
#[tokio::test(start_paused = true)]
async fn a_reinvite_is_served_on_its_retransmission() {
    let (s, probe) = panicking_on_a_copy("ingress-reinvite", a_reinvite).await;
    let mut dialog = s.establish().await;
    probe.arm(1);
    let mut round = dialog.reinvite(Some(OFFER_SDP)).await;
    let cseq = dialog.local_cseq();
    s.h.advance(PAST_A_COPY).await;
    s.alice.repeat_unanswered_requests().await;
    let mut at_bob = s.bob.try_receive("INVITE").await.expect("bob is re-INVITEd");
    at_bob.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    round.expect(200).await;
    dialog.ack_for(cseq, None).await;
    s.bob.receive("ACK").await;
    s.hangup(&mut dialog).await;
    settle_until(|| s.b2bua.is_reaped()).await;
    assert_ended_by_its_parties(&s);
    assert_serves_on(&s, 1).await;
    let _ = s.finish().await;
}

/// bob's 180 is lost, then the first copy of his 200, which he repeats until
/// its ACK: alice is answered.
#[tokio::test(start_paused = true)]
async fn a_2xx_to_an_invite_is_served_on_its_repeat() {
    let of_an_invite =
        |e: &CallEvent| answers(e, Method::Invite, 180) || answers(e, Method::Invite, 200);
    let (s, probe) = panicking_on("ingress-invite-2xx", of_an_invite).await;
    probe.arm(2);
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER_SDP).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    s.h.advance(PAST_A_COPY).await;
    s.bob.repeat_unacked_finals().await;
    call.try_expect_final(200).await.expect("alice is answered");
    let mut dialog = call.ack().await;
    s.bob.receive("ACK").await;
    s.hangup(&mut dialog).await;
    settle_until(|| s.b2bua.is_reaped()).await;
    assert_ended_by_its_parties(&s);
    assert_serves_on(&s, 2).await;
    let _ = s.finish().await;
}

/// The first copy of alice's ACK is lost: her 200 comes again, she sends her
/// ACK again (RFC 3261 §13.2.2.4), and the call is confirmed.
#[tokio::test(start_paused = true)]
async fn an_ack_lost_leaves_the_call_up() {
    let (s, probe) = panicking_on("ingress-ack", |e| asks(e, Method::Ack)).await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER_SDP).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    call.expect(200).await;
    probe.arm(1);
    let mut dialog = call.ack().await;
    let cseq = dialog.local_cseq();
    s.h.advance(PAST_A_COPY).await;
    let _repeats = s.alice.drain().await;
    dialog.ack_for(cseq, None).await;
    s.bob.try_receive("ACK").await.expect("bob's 200 is ACKed");
    s.hangup(&mut dialog).await;
    settle_until(|| s.b2bua.is_reaped()).await;
    assert_ended_by_its_parties(&s);
    assert_serves_on(&s, 1).await;
    let _ = s.finish().await;
}

/// bob's 486 is ACKed by the transaction layer and never comes again: the
/// call ends and alice is answered at once.
#[tokio::test(start_paused = true)]
async fn a_refusal_ends_its_call_and_is_acked() {
    let (s, probe) = panicking_on("ingress-refusal", |e| answers(e, Method::Invite, 486)).await;
    probe.arm(1);
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER_SDP).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    let refused = Instant::now();
    uas.respond(486, "Busy Here").await;
    let acked = s.bob.try_receive("ACK").await;
    let (resp, _) = call.try_expect_final(503).await.expect("alice is answered 503");
    assert_bare_503(&resp);
    let waited = refused.elapsed();
    assert!(waited <= ANSWERED_WITHIN, "alice's 503 is at once: {waited:?}");
    assert!(acked.is_ok(), "bob's 486 is ACKed");
    assert_ended_by_the_panic(&s).await;
    assert_serves_on(&s, 1).await;
    let _ = s.finish().await;
}

/// bob's 200 to the relayed BYE never comes again: the ending call is
/// released at once.
#[tokio::test(start_paused = true)]
async fn the_answer_to_a_relayed_bye_ends_its_call() {
    let (s, probe) = panicking_on("ingress-bye-answer", |e| answers(e, Method::Bye, 200)).await;
    let mut dialog = s.establish().await;
    let mut bye = dialog.bye().await;
    let mut at_bob = s.bob.receive("BYE").await;
    bye.expect(200).await;
    probe.arm(1);
    at_bob.respond(200, "OK").await;
    assert_ended_by_the_panic(&s).await;
    assert_serves_on(&s, 1).await;
    let _ = s.finish().await;
}

/// bob, whose silence is the target, answers alice's INVITE nothing, and the
/// report of its timeout is lost: alice is answered at once.
#[tokio::test(start_paused = true)]
async fn a_timeout_ends_its_call() {
    let (s, probe) =
        panicking_on("ingress-timeout", |e| matches!(e, CallEvent::Timeout { .. })).await;
    probe.arm(1);
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER_SDP).through(s.b2bua.addr).send().await;
    let _unanswered = s.bob.receive("INVITE").await;
    s.h.advance(TIMER_F).await;
    assert_eq!(s.b2bua.metrics().handler_panics_total(), 1, "bob's INVITE timed out");
    let (resp, _) = call.try_expect_final(503).await.expect("alice is answered 503");
    assert_bare_503(&resp);
    let _repeats = s.bob.drain().await;
    assert_ended_by_the_panic(&s).await;
    assert_serves_on(&s, 1).await;
    let _ = s.finish().await;
}

/// alice CANCELs her ringing INVITE and the intake of its report panics: the
/// 200 and the 487 the layer holds leave at once (RFC 3261 §9.2), bob is
/// CANCELled, and her CANCEL ends the call.
#[tokio::test(start_paused = true)]
async fn a_cancel_s_report_reaches_its_turn() {
    let (s, probe) =
        panicking_on("ingress-cancel", |e| matches!(e, CallEvent::Cancelled { .. })).await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER_SDP).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    probe.arm(1);
    let cancelled = Instant::now();
    let mut cancel = call.cancel().await;
    cancel.try_expect(200).await.expect("alice's CANCEL is answered 200");
    call.try_expect_final(487).await.expect("alice's INVITE is answered 487");
    let waited = cancelled.elapsed();
    assert!(waited <= ANSWERED_WITHIN, "alice's answers are at once: {waited:?}");
    let mut bob_cancel = s.bob.try_receive("CANCEL").await.expect("bob is CANCELled");
    bob_cancel.respond(200, "OK").await;
    uas.respond(487, "Request Terminated").await;
    s.bob.receive("ACK").await;
    settle_until(|| s.b2bua.is_reaped()).await;
    assert_ended_by_its_parties(&s);
    assert_serves_on(&s, 1).await;
    let _ = s.finish().await;
}

/// Holds the first turn logged once armed, until `go`, and panics as `panics`
/// does.
struct HoldsATurn {
    panics: Arc<PanicsOn>,
    armed: AtomicBool,
    go: Arc<Notify>,
}

impl TurnProbe for HoldsATurn {
    fn reached(&self, mark: &TurnMark<'_>) -> Option<Hold> {
        let _ = self.panics.reached(mark);
        let holds = mark.point == TurnPoint::Logged && self.armed.swap(false, Ordering::SeqCst);
        let go = self.go.clone();
        holds.then(|| Box::pin(async move { go.notified().await }) as Hold)
    }

    fn shared_step(&self, node: &str, step: SharedStep<'_>) {
        self.panics.shared_step(node, step);
    }
}

/// alice re-INVITEs and CANCELs while her MESSAGE's turn holds the call, and
/// the intake of her CANCEL's report panics: it is judged behind her
/// re-INVITE's turn, which relays the re-INVITE, so bob is CANCELled and the
/// call goes on (RFC 3261 §9.1, §14.1).
#[tokio::test(start_paused = true)]
async fn a_cancel_s_report_waits_for_its_reinvite_s_turn() {
    let probe = PanicsOn::picking(|e| matches!(e, CallEvent::Cancelled { .. }));
    let holds = HoldsATurn { panics: probe.clone(), armed: false.into(), go: Arc::default() };
    let holds = Arc::new(holds);
    let probes = TurnProbes::new(holds.clone());
    let s = B2buaScene::with_b2bua("ingress-cancel-early", |bob_port| {
        B2buaSut::route_all_to("127.0.0.1", bob_port).turn_probe(probes)
    })
    .await;
    s.b2bua.expect_handler_panics();
    let mut dialog = s.establish().await;
    probe.arm(1);
    holds.armed.store(true, Ordering::SeqCst);
    let mut message = dialog.send_request(InDialogMethod::Message).send().await;
    s.h.advance(TURN).await;
    let mut round = dialog.reinvite(Some(OFFER_SDP)).await;
    s.h.advance(PAST_HER_100).await;
    let mut cancel = round.cancel().await;
    s.h.advance(TURN).await;
    assert_eq!(s.b2bua.metrics().handler_panics_total(), 1, "her CANCEL's report");
    holds.go.notify_one();
    s.bob.receive("MESSAGE").await.respond(200, "OK").await;
    message.expect(200).await;
    let mut at_bob = s.bob.try_receive("INVITE").await.expect("bob is re-INVITEd");
    at_bob.respond(100, "Trying").await;
    let mut bob_cancel = s.bob.try_receive("CANCEL").await.expect("bob is CANCELled");
    bob_cancel.respond(200, "OK").await;
    at_bob.respond(487, "Request Terminated").await;
    s.bob.receive("ACK").await;
    cancel.try_expect(200).await.expect("alice's CANCEL is answered 200");
    round.try_expect(487).await.expect("alice's re-INVITE is answered 487");
    s.hangup(&mut dialog).await;
    settle_until(|| s.b2bua.is_reaped()).await;
    assert_ended_by_its_parties(&s);
    assert_serves_on(&s, 1).await;
    let _ = s.finish().await;
}

/// The fire of the call's one keepalive timer is lost, and no other would
/// come: the call ends, both parties hearing a BYE.
#[tokio::test(start_paused = true)]
async fn a_timer_s_fire_ends_its_call() {
    let (s, probe) = panicking_on("ingress-timer", |e| matches!(e, CallEvent::Timer { .. })).await;
    let _dialog = s.establish().await;
    probe.arm(1);
    let mut fired = false;
    for _ in 0..7200 {
        s.h.advance(Duration::from_secs(1)).await;
        fired = probe.left.load(Ordering::SeqCst) == 0;
        if fired {
            break;
        }
    }
    assert!(fired, "a timer of the call fired");
    s.alice.try_receive("BYE").await.expect("alice is sent a BYE").respond(200, "OK").await;
    s.bob.try_receive("BYE").await.expect("bob is sent a BYE").respond(200, "OK").await;
    assert_ended_by_the_panic(&s).await;
    assert_serves_on(&s, 1).await;
    let _ = s.finish().await;
}

/// The topic of an event the node raised itself.
const RAISED: &str = "probe-raised";

fn raised_or_a_verdict(event: &CallEvent) -> bool {
    matches!(event, CallEvent::InternalEvent { topic, .. }
        if topic == RAISED || topic == b2bua::reaper::REAPER_TOPIC)
}

/// An event the node raised for the call of the last turn `probe` saw.
fn raised(probe: &PanicsOn) -> CallEvent {
    CallEvent::InternalEvent {
        call_ref: probe.call_ref.lock().expect("no turn holds it").clone(),
        topic: RAISED.to_string(),
        outcome: String::new(),
        payload: serde_json::Value::Null,
        body: Vec::new(),
        incarnation: None,
    }
}

/// An event the node raised for a call is lost: its call ends.
#[tokio::test(start_paused = true)]
async fn an_event_the_node_raised_ends_its_call() {
    let (s, probe) = panicking_on("ingress-raised", raised_or_a_verdict).await;
    let _dialog = s.establish().await;
    probe.arm(1);
    s.b2bua.post_event(raised(&probe));
    s.alice.try_receive("BYE").await.expect("alice is sent a BYE").respond(200, "OK").await;
    s.bob.try_receive("BYE").await.expect("bob is sent a BYE").respond(200, "OK").await;
    assert_ended_by_the_panic(&s).await;
    assert_serves_on(&s, 1).await;
    let _ = s.finish().await;
}

/// The verdict on the lost event is lost too: no verdict answers a lost
/// verdict, so the call stays as it is, and its parties end it.
#[tokio::test(start_paused = true)]
async fn a_verdict_lost_raises_no_other() {
    let (s, probe) = panicking_on("ingress-verdict", raised_or_a_verdict).await;
    let mut dialog = s.establish().await;
    probe.arm(usize::MAX);
    s.b2bua.post_event(raised(&probe));
    s.h.advance(PAST_A_COPY).await;
    probe.arm(0);
    assert_eq!(s.b2bua.metrics().handler_panics_total(), 2, "the event's and its verdict's");
    s.hangup(&mut dialog).await;
    settle_until(|| s.b2bua.is_reaped()).await;
    assert_eq!(s.b2bua.cdr_records().len(), 1, "one CDR");
    assert_serves_on(&s, 2).await;
    let _ = s.finish().await;
}

/// Every copy of alice's MESSAGE panics, short of the call's first keepalive:
/// the call it names stays up, no verdict is sent on it, and no transaction is
/// left of the copies.
#[tokio::test(start_paused = true)]
async fn the_copies_of_a_message_that_always_panics_leave_its_call_up() {
    let (s, probe) = panicking_on_a_copy("ingress-poisoned", |e| asks(e, Method::Message)).await;
    let mut dialog = s.establish().await;
    let open = s.b2bua.txn_metrics().active_transactions();
    probe.arm(usize::MAX);
    let _unanswered = dialog.send_request(InDialogMethod::Message).send().await;
    for _ in 0..AHEAD_OF_THE_KEEPALIVE.div_duration_f64(T1) as usize {
        s.h.advance(T1).await;
        s.alice.repeat_unanswered_requests().await;
    }
    s.h.advance(PAST_A_COPY).await;
    let copies = s.b2bua.metrics().handler_panics_total();
    assert!(copies > 5, "each copy is a first arrival: {copies}");
    assert_eq!(s.b2bua.metrics().reaper_verdicts_total(), 0, "no verdict on the call");
    let left = s.b2bua.txn_metrics().active_transactions();
    assert!(left <= open, "no transaction is left of the copies: {left}, {open} before");
    s.hangup(&mut dialog).await;
    settle_until(|| s.b2bua.is_reaped()).await;
    assert_ended_by_its_parties(&s);
    assert_serves_on(&s, copies).await;
    let _ = s.finish().await;
}

/// bob sends his 200 to alice's relayed MESSAGE a second time past Timer K, and
/// that copy is lost: no transaction awaits it, so the call stays up.
#[tokio::test(start_paused = true)]
async fn a_final_no_transaction_awaits_ends_nothing() {
    let (s, probe) =
        panicking_on("ingress-stray-final", |e| answers(e, Method::Message, 200)).await;
    let mut dialog = s.establish().await;
    let mut message = dialog.send_request(InDialogMethod::Message).send().await;
    let mut at_bob = s.bob.receive("MESSAGE").await;
    at_bob.respond(200, "OK").await;
    message.expect(200).await;
    s.h.advance(PAST_TIMER_K).await;
    probe.arm(1);
    at_bob.respond(200, "OK").await;
    s.h.advance(PAST_A_COPY).await;
    s.hangup(&mut dialog).await;
    settle_until(|| s.b2bua.is_reaped()).await;
    assert_ended_by_its_parties(&s);
    assert_serves_on(&s, 1).await;
    let _ = s.finish().await;
}
