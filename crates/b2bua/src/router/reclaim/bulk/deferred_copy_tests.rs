//! The caller's copies of the initial INVITE of an undecided call whose bulk
//! park was deferred because a turn held its lock. A copy queues on the
//! call's queue, keeping the transaction the layer opened for it, and is
//! judged at its turn as a parked call's copy is: left with nothing sent while
//! the call is parked, absorbed by the INVITE's rebuilt transaction once the
//! call is armed, the bare 503 once the call is gone. It never arms the call. The
//! caller's INVITE is answered once, its retransmissions meet that answer,
//! and no copy is admitted as a new call (ADR-0022).

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use call::Call;
use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint};
use sip_net_testkit::SimulatedSignalingNetwork;

use crate::config::B2buaConfig;
use crate::decision::test_adapter::reject;
use crate::decision::ScriptedDecisionEngine;
use crate::initial_invite::build_initial_call;
use crate::metrics::RemovalClass;
use crate::router::test_support::{invite, node_probed, put_body, src, Node, NODE_SIP_ADDR};
use crate::router::ReplCommand;
use crate::store::{CallGuard, CallStore, PartitionRole, PutOpts};
use crate::turn_probe::TurnProbes;

const PRI: PartitionRole = PartitionRole::Primary;
pub(super) const CID: &str = "retransmitted";

/// A node whose reboot reclaim deferred the park of an undecided call of its
/// own, a turn holding its lock, the node's endpoint reading ready or, when
/// `closed`, not. Its decision, asked again, refuses the call busy.
pub(super) struct Scene {
    pub(super) n: Node,
    caller: Box<dyn UdpEndpoint>,
    pub(super) call: Call,
    held: Option<CallGuard>,
    pub(super) asked: Arc<AtomicUsize>,
}

impl Scene {
    pub(super) async fn deferred(closed: bool) -> Self {
        Self::reclaimed(closed, true).await
    }

    /// The same node, its reclaim having parked the call at once, no turn
    /// holding its lock, behind a closed gate.
    pub(super) async fn parked() -> Self {
        Self::reclaimed(true, false).await
    }

    async fn reclaimed(closed: bool, deferred: bool) -> Self {
        Self::reclaimed_with(closed, deferred, |_| {}).await
    }

    /// [`reclaimed`](Self::reclaimed) on a node whose config `tune` sets.
    async fn reclaimed_with(
        closed: bool,
        deferred: bool,
        tune: impl FnOnce(&mut B2buaConfig),
    ) -> Self {
        let mut s = Self::before_the_reclaim(closed, tune).await;
        s.record_arrives().await;
        if deferred {
            s.hold().await;
        }
        s.reclaim().await;
        s
    }

    /// The same node before the call's record reached it.
    pub(super) async fn before_the_reclaim(
        closed: bool,
        tune: impl FnOnce(&mut B2buaConfig),
    ) -> Self {
        Self::before_the_reclaim_on(closed, tune, Default::default()).await
    }

    /// The same node, its endpoint reading ready, reporting its turns to
    /// `probes`, before the call's record reached it.
    pub(super) async fn probed(probes: TurnProbes) -> Self {
        Self::before_the_reclaim_on(false, |_| {}, probes).await
    }

    /// [`probed`](Self::probed), its endpoint reading not ready.
    pub(super) async fn probed_closed(probes: TurnProbes) -> Self {
        Self::before_the_reclaim_on(true, |_| {}, probes).await
    }

    async fn before_the_reclaim_on(
        closed: bool,
        tune: impl FnOnce(&mut B2buaConfig),
        probes: TurnProbes,
    ) -> Self {
        let net = SimulatedSignalingNetwork::new(1);
        let asked = Arc::new(AtomicUsize::new(0));
        let count = asked.clone();
        let busy = ScriptedDecisionEngine::builder()
            .fallback(move |_| {
                count.fetch_add(1, Ordering::SeqCst);
                reject(486, "Busy Here")
            })
            .build();
        let n = node_probed(&net, "w0", Arc::new(busy), tune, Vec::new(), probes).await;
        let caller = net.bind_udp(BindUdpOpts::new(src(), 64)).await.unwrap();
        if closed {
            n.membership.set_conditions("w0", false, false);
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let config = B2buaConfig { self_ordinal: "w0".into(), ..Default::default() };
        let mut ids = sip_ids::TurnIds::fixed(1);
        let call = build_initial_call(&invite("w0", "w1", CID), src(), &config, &mut ids, 0);
        Self { n, caller, call, held: None, asked }
    }

    /// The call's record reaches the node's store.
    pub(super) async fn record_arrives(&self) {
        put_body(&self.n.store, PRI, "w0", &self.call).await;
    }

    /// The node's reboot reclaim runs over its partition.
    pub(super) async fn reclaim(&self) {
        let sender = self.n.core.fail_back_sender().expect("a wired node");
        sender.send(ReplCommand::ReclaimAll).unwrap();
        sip_clock::testkit::settle().await;
    }

    /// The caller sends `raw` to the node, which has not taken it yet.
    pub(super) async fn send_now(&self, raw: &[u8]) {
        self.caller.send_to(raw, SocketAddr::from(NODE_SIP_ADDR)).await.unwrap();
    }

    /// The caller sends `raw` to the node.
    pub(super) async fn send(&self, raw: &[u8]) {
        self.send_now(raw).await;
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    /// The caller retransmits its INVITE.
    pub(super) async fn retransmit(&self) {
        self.send(invite("w0", "w1", CID).image()).await;
    }

    /// A turn takes the call's lock.
    pub(super) async fn hold(&mut self) {
        self.held = Some(self.n.core.router_ctx().state.lock(&self.call.call_ref).await);
    }

    /// The turn holding the call's lock lets it go.
    pub(super) async fn let_go(&mut self) {
        drop(self.held.take());
        sip_clock::testkit::settle().await;
    }

    pub(super) fn open(&self) {
        self.n.membership.set_conditions("w0", true, false);
    }

    /// The finals the caller receives within half a second, whole.
    pub(super) async fn finals(&self) -> Vec<String> {
        let mut finals = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
        while let Ok(Some(p)) = tokio::time::timeout_at(deadline, self.caller.recv()).await {
            let text = String::from_utf8_lossy(&p.raw).to_string();
            if !text.starts_with("SIP/2.0 1") {
                finals.push(text);
            }
        }
        finals
    }

    /// The caller's INVITE draws one final, `status`, which its transaction
    /// repeats until the ACK and its next retransmission meets again; the
    /// caller ACKs it.
    pub(super) async fn answered_once(&self, status: &str) {
        let finals = self.finals().await;
        assert!(!finals.is_empty(), "a final reaches the caller");
        assert!(finals.iter().all(|f| *f == finals[0]), "one final, repeated: {finals:?}");
        assert!(finals[0].starts_with(status), "{status}: {finals:?}");
        self.retransmit().await;
        let again = self.finals().await;
        assert!(!again.is_empty(), "the retransmission is answered");
        assert!(again.iter().all(|f| *f == finals[0]), "with the same final: {again:?}");
        self.send(&ack_of(&finals[0])).await;
    }

    /// The parked call left its caller's INVITE unanswered, its decision
    /// unasked; once the node's endpoint reads ready the decision is asked
    /// once and her INVITE draws its refusal, once.
    pub(super) async fn answered_by_the_armed_call(&self) {
        let early = self.finals().await;
        assert!(early.is_empty(), "nothing answers the copy while parked: {early:?}");
        assert!(self.n.core.router_ctx().state.is_parked(&self.call.call_ref), "still parked");
        assert_eq!(self.asked.load(Ordering::SeqCst), 0, "nothing is asked while parked");
        self.open();
        self.answered_once("SIP/2.0 486").await;
        assert_eq!(self.asked.load(Ordering::SeqCst), 1, "the decision asked again once");
        self.no_new_call(1).await;
    }

    /// No copy was admitted as a new call, and nothing is left once the
    /// INVITE's transaction ended.
    pub(super) async fn no_new_call(&self, cdrs: usize) {
        let ctx = self.n.core.router_ctx();
        let counts = crate::new_calls::NewCallCounts::compose(
            ctx.metrics.new_calls(),
            Default::default(),
            Default::default(),
        );
        assert_eq!(counts.total(), 0, "no copy is a new call");
        let written =
            self.n.cdr.snapshot().into_iter().filter(|c| c.call_ref == self.call.call_ref);
        assert_eq!(written.count(), cdrs, "the reclaimed call's CDRs");
        tokio::time::sleep(Duration::from_secs(40)).await;
        assert_eq!(ctx.state.active_count(), 0, "no call is left");
        assert_eq!(ctx.state.lock_count(), 0, "no lock entry is left behind");
        assert_eq!(self.n.metrics.timer_live(), 0, "no timer is left behind");
    }

    /// The call's one CDR states the caller's CANCEL: its cause and its event.
    pub(super) fn cancel_cdr(&self) {
        let cdrs = self.n.cdr.snapshot();
        let cdr = cdrs.iter().find(|c| c.call_ref == self.call.call_ref).expect("the call's CDR");
        let cause = cdr.termination.as_ref().map(|t| t.cause);
        assert_eq!(cause, Some(call::TerminationCause::RemoteCancel), "ended by the CANCEL");
        let cancel = cdr.events.iter().any(|e| e.event_type == call::CdrEventType::Cancel);
        assert!(cancel, "its CANCEL recorded: {:?}", cdr.events);
    }

    /// The call's record is gone from the store: it ended under the holding
    /// turn, or its TTL ran out.
    pub(super) async fn record_gone(&self) {
        let keys = call::call_index_keys(&self.call);
        let opts = PutOpts::default();
        let r = &self.call.call_ref;
        self.n.store.delete_call(PRI, "w0", r, &keys, false, &opts).await.unwrap();
    }
}

/// The caller's ACK of the non-2xx final `response` to its INVITE: the
/// INVITE's branch, the final's To (RFC 3261 §17.1.1.3).
pub(super) fn ack_of(response: &str) -> Vec<u8> {
    let to = response.lines().find(|l| l.starts_with("To:")).expect("the final's To");
    format!(
        "ACK sip:bob@example.com SIP/2.0\r\n\
         Via: SIP/2.0/UDP 10.0.0.9:5060;branch=z9hG4bK-{CID}\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:alice@example.com>;tag=alicetag\r\n\
         {to}\r\n\
         Call-ID: {CID}@10.0.0.9\r\n\
         CSeq: 1 ACK\r\n\
         Content-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

/// The caller's CANCEL of its INVITE (RFC 3261 §9.1).
pub(super) fn cancel() -> Vec<u8> {
    format!(
        "CANCEL sip:bob@example.com SIP/2.0\r\n\
         Via: SIP/2.0/UDP 10.0.0.9:5060;branch=z9hG4bK-{CID}\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:alice@example.com>;tag=alicetag\r\n\
         To: <sip:bob@example.com>\r\n\
         Call-ID: {CID}@10.0.0.9\r\n\
         CSeq: 1 CANCEL\r\n\
         Content-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

#[tokio::test(start_paused = true)]
async fn a_retransmission_of_a_deferred_calls_invite_is_served_by_the_reclaimed_call() {
    let mut s = Scene::deferred(false).await;
    s.retransmit().await;
    assert_eq!(s.n.core.router_ctx().unborn.count(), 0, "admitted as no new call");
    s.let_go().await;

    s.answered_once("SIP/2.0 486").await;
    assert_eq!(s.asked.load(Ordering::SeqCst), 1, "the decision asked again once");
    s.no_new_call(1).await;
}

/// A parked call behind a closed gate, its park not deferred, leaves its
/// caller's INVITE retransmission to the transaction its arming rebuilds: a
/// retransmission names the INVITE's own transaction (RFC 3261 §17.2.3), so
/// it is no merged request (§8.2.2.2).
#[tokio::test(start_paused = true)]
async fn a_retransmission_to_a_parked_call_behind_a_closed_gate_waits_for_the_armed_call() {
    let s = Scene::parked().await;
    s.retransmit().await;
    s.answered_by_the_armed_call().await;
}

/// Behind a closed gate a copy queues behind the deferred park, unjudged,
/// and is left, once the park ran, to the call's arming, as a parked call's
/// copy is.
#[tokio::test(start_paused = true)]
async fn retransmissions_behind_a_closed_gate_wait_for_the_armed_call() {
    let mut s = Scene::deferred(true).await;
    s.retransmit().await;
    s.retransmit().await;
    s.let_go().await;
    s.answered_by_the_armed_call().await;
}

/// The record went while a copy waited behind the arming: the park finds no
/// call, and the copy draws the bare 503 of a caller never answered.
#[tokio::test(start_paused = true)]
async fn a_copy_queued_for_a_call_gone_by_its_park_is_answered_once() {
    let mut s = Scene::deferred(false).await;
    s.retransmit().await;
    s.record_gone().await;
    s.let_go().await;

    s.answered_once("SIP/2.0 503 Service Unavailable").await;
    assert_eq!(s.asked.load(Ordering::SeqCst), 0, "no decision is asked");
    s.no_new_call(0).await;
}

/// The holding turn ended the call and queued its release: a copy offered
/// to the released queue draws the bare 503 of a caller never answered.
#[tokio::test(start_paused = true)]
async fn a_copy_meeting_its_deferred_calls_release_is_answered_once() {
    let mut s = Scene::deferred(false).await;
    s.record_gone().await;
    let r = s.call.call_ref.clone();
    s.n.core.router_ctx().dispatcher.release(&r, RemovalClass::Terminated);
    s.retransmit().await;
    s.let_go().await;

    s.answered_once("SIP/2.0 503 Service Unavailable").await;
    assert_eq!(s.asked.load(Ordering::SeqCst), 0, "no decision is asked");
    s.no_new_call(0).await;
}

/// The caller CANCELs its INVITE while a copy is queued behind the park with
/// the gate closed: the setup ends cancelled, its decision never asked. A
/// guard of the cancelled setup's turn, which ends the call with the cancel's
/// cause on its own; the setup-CANCEL mark is proven by the open-gate case.
#[tokio::test(start_paused = true)]
async fn a_cancel_while_a_copy_waits_ends_the_setup_unasked() {
    cancelled_while_a_copy_waits(true).await;
}

/// The caller CANCELs its INVITE while a copy is queued behind the arming
/// with the gate open: the 487 its transaction holds still leaves, and the
/// arming asks no decision for the cancelled setup.
#[tokio::test(start_paused = true)]
async fn a_cancel_while_a_copy_is_queued_behind_the_arming_ends_the_setup_unasked() {
    cancelled_while_a_copy_waits(false).await;
}

/// The caller CANCELs its INVITE while a copy waits on the deferred call's
/// queue, behind its park with the gate `closed`, else behind its arming.
async fn cancelled_while_a_copy_waits(closed: bool) {
    let mut s = Scene::deferred(closed).await;
    s.retransmit().await;
    s.send(&cancel()).await;
    s.let_go().await;
    s.open();

    let finals = s.finals().await;
    let cancel_ok = finals.iter().filter(|f| f.contains("CSeq: 1 CANCEL")).count();
    let invite_finals: Vec<&String> =
        finals.iter().filter(|f| f.contains("CSeq: 1 INVITE")).collect();
    assert!(cancel_ok >= 1, "the CANCEL is answered: {finals:?}");
    assert!(!invite_finals.is_empty(), "the INVITE is answered: {finals:?}");
    assert!(invite_finals.iter().all(|f| f.starts_with("SIP/2.0 487")), "487 alone: {finals:?}");
    s.send(&ack_of(invite_finals[0])).await;
    assert_eq!(s.asked.load(Ordering::SeqCst), 0, "no decision is asked");
    s.cancel_cdr();
    s.no_new_call(1).await;
}

/// Before the gate opens, the arming it holds back queued: a copy behind it
/// finds the call still parked at its turn and arms nothing; the arming, once
/// released, answers the caller.
#[tokio::test(start_paused = true)]
async fn a_copy_behind_an_arming_the_gate_holds_back_never_arms_the_call() {
    let mut s = Scene::deferred(false).await;
    s.n.membership.set_conditions("w0", false, false);
    tokio::time::sleep(Duration::from_millis(100)).await;
    s.retransmit().await;
    s.let_go().await;
    s.answered_by_the_armed_call().await;
}

/// The record went while a copy waited behind the park with the gate closed:
/// the copy draws the bare 503 of a caller never answered.
#[tokio::test(start_paused = true)]
async fn a_copy_queued_behind_a_closed_gate_for_a_call_gone_by_its_park_is_answered_once() {
    let mut s = Scene::deferred(true).await;
    s.retransmit().await;
    s.record_gone().await;
    s.let_go().await;

    s.answered_once("SIP/2.0 503 Service Unavailable").await;
    s.open();
    assert_eq!(s.asked.load(Ordering::SeqCst), 0, "no decision is asked");
    s.no_new_call(0).await;
}

/// The gate opens after a copy queued behind the park: the arming queues
/// behind the copy, which is judged at its turn, the call still parked; the
/// arming then asks the decision again and answers the caller.
#[tokio::test(start_paused = true)]
async fn a_copy_queued_before_the_gate_opens_is_judged_at_its_turn() {
    let mut s = Scene::deferred(true).await;
    s.retransmit().await;
    s.open();
    tokio::time::sleep(Duration::from_millis(100)).await;
    s.let_go().await;

    s.answered_once("SIP/2.0 486").await;
    assert_eq!(s.asked.load(Ordering::SeqCst), 1, "the decision asked again once");
    s.no_new_call(1).await;
}

/// The caller's CANCEL of the deferred call's INVITE, taken in through
/// ingress as the router loop takes it, amid that call's deferral.
async fn cancel_taken_in(s: &Scene) {
    let mut parks = crate::router::deferred_parks::DeferredParks::default();
    parks.defer(s.call.clone());
    let cancelled = b2bua_sdk::event::CallEvent::Cancelled {
        home: 0,
        call_id: s.call.a_leg.call_id.clone(),
        from_tag: "alicetag".into(),
        invite_cseq: Some(1),
        in_dialog: false,
        headers: Vec::new(),
        to_tag: Some("t".into()),
        at_ms: 0,
        peer: None,
        zone: None,
    };
    let ctx = s.n.core.router_ctx();
    crate::router::ingress::on_event(ctx, cancelled, Default::default(), Some(&parks)).await;
}

/// The caller's CANCEL of a deferred call's INVITE reaches a queue its last
/// turn released, the call gone: the setup-CANCEL mark it set stays behind no
/// turn that would clear it, so none is left.
#[tokio::test(start_paused = true)]
async fn a_cancel_discarded_behind_its_deferred_calls_release_leaves_no_mark() {
    let mut s = Scene::deferred(true).await;
    s.record_gone().await;
    let ctx = s.n.core.router_ctx();
    let r = s.call.call_ref.clone();
    // The call's queue, its park waiting on the lock, is released: the state
    // a gone call's last turn leaves until its worker takes the release.
    ctx.dispatcher.release(&r, RemovalClass::Orphan);
    cancel_taken_in(&s).await;
    assert_eq!(ctx.state.setup_cancelled_count(), 0, "no mark outlives the discarded CANCEL");

    s.let_go().await;
    s.open();
    s.no_new_call(0).await;
}

/// The caller's CANCELs of a deferred call's INVITE overflow its queue: the
/// one discarded for want of room leaves the mark the queued one stands on,
/// so the arming asks nothing of a caller who has her 487.
#[tokio::test(start_paused = true)]
async fn a_cancel_discarded_for_want_of_room_keeps_the_mark() {
    let mut s = Scene::reclaimed_with(true, true, |c| c.per_call_queue_depth = 1).await;
    s.record_gone().await;
    let ctx = s.n.core.router_ctx();
    for _ in 0..3 {
        cancel_taken_in(&s).await;
    }
    assert_eq!(ctx.state.setup_cancelled_count(), 1, "the queued CANCEL's mark stays");

    s.let_go().await;
    s.open();
    assert_eq!(s.asked.load(Ordering::SeqCst), 0, "no decision is asked");
    s.no_new_call(0).await;
}
