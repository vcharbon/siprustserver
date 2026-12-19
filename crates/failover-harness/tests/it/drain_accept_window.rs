//! **A draining worker accepts a new call that reaches it for its accept
//! window W, then refuses each with a bare 503, and its drain exits no
//! earlier than W and never while a call awaits its routing decision**
//! (ADR-0031 D2). W outlasts the front proxies' probe interval and timeout:
//! a proxy that has not read the drain yet, a static pool's among them, may
//! still place a new call on the worker that long.
//!
//! ```text
//!   window   b1 drains, the proxy still places on it · +1 s INVITE ─▶ b1:
//!            served, one CDR · +3 s INVITE ─▶ b1 ─▶ bare 503, no consult,
//!            the callee never dialled, one CDR
//!   idle     b1 drains with no call, the host exits it when the drain
//!            returns · +1.5 s INVITE ─▶ b1: served · the drain returns
//!            quiescent at W, not before
//!   decision INVITE ─▶ b1, its decision answers in 4.5 s · +1.5 s b1 is
//!            withdrawn and drains, the host exits it (endpoint gone, process
//!            dead) when the drain returns · the decision lands at +3 s: b1
//!            dials the callee, who answers, then exits caught up · the BYE
//!            reaches b2 · the caller is answered, one consult, one CDR
//!   late     a static pool · +2.4 s INVITE ─▶ b1, inside W, its decision
//!            answers in 4.5 s · b1 exits caught up once it is applied,
//!            inside the grace (W + the decision timeout) · the caller is
//!            answered, one consult, one CDR
//!   forced   INVITE ─▶ b1, its decision answers in 4.5 s · +0.5 s b1 is
//!            force-deleted: its endpoint leaves the slice, it drains, and
//!            2 s later it is killed with the decision in flight · b2
//!            confirms the death and asks the decision again inside the
//!            start bound · the caller is answered, the callee dialled once,
//!            one CDR
//!   static   a static pool: no slice, the proxy places on its probe's
//!            answers · a call on b1 backed by b2 · b1 drains, the host
//!            exits it when the drain returns: caught up once W has ended,
//!            inside the grace · the probe reads b1 dead · the caller's BYE
//!            ─▶ b2 ─▶ 200 · b1 restarts in place, one CDR
//! ```
//!
//! In a static pool no worker reads itself withdrawn: past W it refuses
//! every new call, so nothing new can arrive, the caught-up exit's
//! precondition.
//!
//! An exit while the decision is in flight would leave the copy to ask it
//! again 4.2 s after the INVITE's receipt, past its start bound, and refuse
//! the caller the bare 503 (ADR-0070).

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::ScriptedDecisionEngine;
use failover_harness::{
    worker_ordinals, DrainBounds, DrainExit, DrainOutcome, FailoverHarness, PendingDrain,
    ReplicatedB2buaSut, WorkerHealth,
};
use scenario_harness::callflow::{hangup, ANSWER_SDP, OFFER_SDP};
use sip_message::header::HeaderName;

use crate::departure_support::{bring_up_deciding, call_id_placed_on, CountedDecision};
use crate::inflight_resend::{reboot_and_reclaim, settle_to_one_cdr};
use crate::undecided_call_settled_on_departure::{dialled, rejections_to};

const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";

/// The accept window: the proxies' probe interval and timeout, 1000 + 1600 ms.
const W: Duration = Duration::from_millis(2_600);

/// The deployed drain bounds: the caught-up floor at W, the grace at W and
/// the 5 s decision timeout.
const BOUNDS: DrainBounds = DrainBounds {
    grace: Duration::from_millis(7_600),
    accept: W,
    floor: W,
    release_flush: Duration::from_secs(3),
    cdr_flush: Duration::ZERO,
    head_read: Duration::ZERO,
};

/// How long the routing decision takes to answer: inside the 5 s decision
/// timeout, past the 4 s start bound.
const SLOW_DECISION: Duration = Duration::from_millis(4_500);

/// The host of a draining worker: the drain runs while the timeline is
/// driven, and the instant it returns the process exits, as the runner exits
/// on the drain's return.
struct Host {
    drain: PendingDrain,
    exited: Option<(DrainOutcome, i64)>,
    /// Whether the endpoint leaves the slice as the process exits.
    departs: bool,
}

impl Host {
    /// Start the drain of `node` under [`BOUNDS`].
    fn drain(fh: &mut FailoverHarness, node: &ReplicatedB2buaSut, departs: bool) -> Self {
        Self { drain: fh.begin_drain_pending(node, BOUNDS), exited: None, departs }
    }

    /// Drive `dur` in 100 ms steps; the drain's return ends the process.
    async fn advance(
        &mut self,
        fh: &mut FailoverHarness,
        node: &mut ReplicatedB2buaSut,
        dur: Duration,
    ) {
        self.advance_until(fh, node, dur, |_| false).await;
    }

    /// [`advance`](Self::advance), stopping at the first step boundary where
    /// `reached` holds, read before the drain is polled there.
    async fn advance_until(
        &mut self,
        fh: &mut FailoverHarness,
        node: &mut ReplicatedB2buaSut,
        dur: Duration,
        reached: impl Fn(&FailoverHarness) -> bool,
    ) {
        let end = fh.now_ms() + i64::try_from(dur.as_millis()).unwrap();
        loop {
            if reached(fh) {
                return;
            }
            if self.exited.is_none() {
                if let Some(out) = self.drain.poll() {
                    let ordinal = node.ordinal().to_string();
                    if self.departs {
                        fh.depart(&ordinal);
                    }
                    fh.mark(&ordinal, None, "crash", "the drained process exits");
                    node.crash();
                    self.exited = Some((out, fh.now_ms()));
                }
            }
            if fh.now_ms() >= end {
                return;
            }
            fh.advance(Duration::from_millis(100)).await;
        }
    }
}

/// The CDRs `nodes` wrote for the call on Call-ID `call_id`.
fn cdrs_of(nodes: &[&ReplicatedB2buaSut], call_id: &str) -> usize {
    nodes
        .iter()
        .map(|n| n.cdr_records().iter().filter(|r| r.call_ref.contains(call_id)).count())
        .sum()
}

#[tokio::test(start_paused = true)]
async fn a_draining_worker_serves_a_new_call_inside_its_window_and_refuses_one_after_it() {
    let name = "drain-window-accepts-then-refuses";
    let mut fh = FailoverHarness::new(name, &["b1", "b2"]);
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let route = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.1", 5070));
    let (decision, consults) = CountedDecision::counting(route, Duration::from_millis(100));
    let (proxy, b1, b2) = bring_up_deciding(&mut fh, decision).await;

    let mut drain = fh.begin_drain_pending(&b1, BOUNDS);
    fh.advance(Duration::from_secs(1)).await;
    let inside = call_id_placed_on("b1", "inside");
    let invite = alice.invite(&bob).with_sdp(OFFER_SDP).through(proxy.addr());
    let mut call = invite.with_call_id(&inside).send().await;
    let mut uas = bob.receive("INVITE").await;
    assert_eq!(worker_ordinals(uas.request()).0, "b1", "the proxy still places on b1");
    uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    let inside_ref = format!("b1|{inside}|{}", dialog.local_tag());
    hangup(&mut dialog, &bob).await;

    fh.advance(Duration::from_millis(1_500)).await;
    let after = call_id_placed_on("b1", "after");
    let invite = alice.invite(&bob).with_sdp(OFFER_SDP).through(proxy.addr());
    let mut refused_call = invite.with_call_id(&after).send().await;
    let refused = refused_call.expect(503).await;
    assert!(!refused.has(&HeaderName::RetryAfter), "a bare 503: no Retry-After");
    assert!(!refused.has(&HeaderName::Reason), "a bare 503: no Reason");
    fh.advance(Duration::from_secs(5)).await;

    assert_eq!(dialled(&fh, &bob), 1, "the callee is dialled for the call inside W only");
    assert_eq!(consults.load(Ordering::SeqCst), 1, "the call refused after W asks nothing");
    assert_eq!(rejections_to(&fh, &alice), 1, "one refusal, the call after W");
    assert_eq!(cdrs_of(&[&b1, &b2], &after), 1, "the refused call writes one CDR");
    settle_to_one_cdr(&fh, &[&alice, &bob], &[&b1, &b2], &inside_ref).await;
    assert!(drain.poll().is_some(), "the drain of an idle worker returned");
    fh.assert_sip_rfc_clean(name);
    fh.tear_down().await;
    drop(proxy);
}

#[tokio::test(start_paused = true)]
async fn an_idle_draining_worker_outlives_its_window_and_serves_a_call_inside_it() {
    let name = "drain-window-idle-exit";
    let mut fh = FailoverHarness::new(name, &["b1", "b2"]);
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let route = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.1", 5070));
    let (decision, consults) = CountedDecision::counting(route, Duration::from_millis(100));
    let (proxy, mut b1, b2) = bring_up_deciding(&mut fh, decision).await;

    let t0 = fh.now_ms();
    let mut host = Host::drain(&mut fh, &b1, false);
    host.advance(&mut fh, &mut b1, Duration::from_millis(1_500)).await;
    let inside = call_id_placed_on("b1", "idle");
    let invite = alice.invite(&bob).with_sdp(OFFER_SDP).through(proxy.addr());
    let mut call = invite.with_call_id(&inside).send().await;
    let mut uas = bob.receive("INVITE").await;
    assert_eq!(worker_ordinals(uas.request()).0, "b1", "the proxy still places on b1");
    uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    let inside_ref = format!("b1|{inside}|{}", dialog.local_tag());
    hangup(&mut dialog, &bob).await;
    host.advance(&mut fh, &mut b1, Duration::from_secs(3)).await;

    let (out, exited_at) = host.exited.expect("the drain returned and the process exited");
    assert_eq!(out.exit, DrainExit::Quiescent, "nothing live at the exit: {out:?}");
    let w = i64::try_from(W.as_millis()).unwrap();
    assert!(exited_at - t0 >= w, "the process exits no earlier than W: {}", exited_at - t0);
    assert_eq!(consults.load(Ordering::SeqCst), 1);
    assert_eq!(rejections_to(&fh, &alice), 0, "the caller inside W is not refused");
    settle_to_one_cdr(&fh, &[&alice, &bob], &[&b1, &b2], &inside_ref).await;
    fh.assert_sip_rfc_clean(name);
    fh.tear_down().await;
    drop(proxy);
}

#[tokio::test(start_paused = true)]
async fn a_drain_exits_only_once_the_call_awaiting_its_routing_decision_is_decided() {
    let name = "drain-waits-for-the-routing-decision";
    let mut fh = FailoverHarness::new(name, &["b1", "b2"]);
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let route = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.1", 5070));
    let (decision, consults) = CountedDecision::counting(route, SLOW_DECISION);
    let (proxy, mut b1, b2) = bring_up_deciding(&mut fh, decision).await;

    let undecided = call_id_placed_on("b1", "undecided");
    let invite = alice.invite(&bob).with_sdp(OFFER_SDP).through(proxy.addr());
    let mut call = invite.with_call_id(&undecided).send().await;
    call.expect(100).await;
    let received = fh.now_ms();
    fh.advance(Duration::from_millis(1_500)).await;

    fh.withdraw_routing("b1");
    let t0 = fh.now_ms();
    let mut host = Host::drain(&mut fh, &b1, true);
    let dials = |fh: &FailoverHarness| dialled(fh, &bob) > 0;
    host.advance_until(&mut fh, &mut b1, Duration::from_secs(4), dials).await;
    assert_eq!(rejections_to(&fh, &alice), 0, "the caller is not refused");

    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    let call_ref = format!("b1|{undecided}|{}", dialog.local_tag());
    host.advance(&mut fh, &mut b1, Duration::from_secs(4)).await;

    let (out, exited_at) = host.exited.expect("the drain returned and the process exited");
    assert_eq!(out.exit, DrainExit::CaughtUp, "b2 holds the dialled call: {out:?}");
    let decided = received + i64::try_from(SLOW_DECISION.as_millis()).unwrap();
    assert!(exited_at >= decided, "the exit waits for the decision: {exited_at} < {decided}");
    assert!(out.elapsed < BOUNDS.grace, "and exits inside the grace: {out:?}");
    assert!(exited_at - t0 >= i64::try_from(W.as_millis()).unwrap());
    hangup(&mut dialog, &bob).await;
    fh.advance(Duration::from_secs(5)).await;
    assert_eq!(dialled(&fh, &bob), 1, "the callee is dialled once");
    assert_eq!(consults.load(Ordering::SeqCst), 1, "the decision is asked once");
    assert_eq!(rejections_to(&fh, &alice), 0, "the caller is answered");
    settle_to_one_cdr(&fh, &[&alice, &bob], &[&b1, &b2], &call_ref).await;
    fh.assert_sip_rfc_clean(name);
    fh.tear_down().await;
    drop(proxy);
}

#[tokio::test(start_paused = true)]
async fn a_static_pool_worker_exits_caught_up_once_its_window_has_ended() {
    let name = "drain-window-static-pool";
    let mut fh = FailoverHarness::new(name, &["b1", "b2"]);
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let route = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.1", 5070));
    let (decision, consults) = CountedDecision::counting(route, Duration::from_millis(100));
    let (proxy, mut b1, b2) = bring_up_deciding(&mut fh, decision).await;

    let held = call_id_placed_on("b1", "static");
    let invite = alice.invite(&bob).with_sdp(OFFER_SDP).through(proxy.addr());
    let mut call = invite.with_call_id(&held).send().await;
    let mut uas = bob.receive("INVITE").await;
    assert_eq!(worker_ordinals(uas.request()), ("b1".to_string(), "b2".to_string()));
    uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    let call_ref = format!("b1|{held}|{}", dialog.local_tag());
    fh.advance(Duration::from_millis(500)).await;

    let t0 = fh.now_ms();
    let mut host = Host::drain(&mut fh, &b1, false);
    host.advance(&mut fh, &mut b1, Duration::from_secs(4)).await;
    let (out, exited_at) = host.exited.expect("the drain returned and the process exited");
    assert_eq!(out.exit, DrainExit::CaughtUp, "b2 holds the live call: {out:?}");
    assert!(exited_at - t0 >= i64::try_from(W.as_millis()).unwrap(), "no exit before W");
    assert!(out.elapsed < BOUNDS.grace, "the exit comes inside the grace: {out:?}");

    proxy.set_health("b1", WorkerHealth::Dead);
    fh.advance(Duration::from_secs(1)).await;
    hangup(&mut dialog, &bob).await;
    fh.advance(Duration::from_secs(5)).await;
    assert_eq!(consults.load(Ordering::SeqCst), 1);
    assert_eq!(rejections_to(&fh, &alice), 0);
    reboot_and_reclaim(&mut fh, &mut b1, &b2, "b1", &proxy).await;
    settle_to_one_cdr(&fh, &[&alice, &bob], &[&b1, &b2], &call_ref).await;
    fh.assert_sip_rfc_clean(name);
    fh.tear_down().await;
    drop(proxy);
}

#[tokio::test(start_paused = true)]
async fn a_call_accepted_as_the_window_ends_is_decided_before_the_exit_inside_the_grace() {
    let name = "drain-window-then-a-slow-decision";
    let mut fh = FailoverHarness::new(name, &["b1", "b2"]);
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let route = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.1", 5070));
    let (decision, consults) = CountedDecision::counting(route, SLOW_DECISION);
    let (proxy, mut b1, b2) = bring_up_deciding(&mut fh, decision).await;

    let t0 = fh.now_ms();
    let mut host = Host::drain(&mut fh, &b1, false);
    host.advance(&mut fh, &mut b1, Duration::from_millis(2_400)).await;
    let late = call_id_placed_on("b1", "late");
    let invite = alice.invite(&bob).with_sdp(OFFER_SDP).through(proxy.addr());
    let mut call = invite.with_call_id(&late).send().await;
    call.expect(100).await;
    let received = fh.now_ms();
    let dials = |fh: &FailoverHarness| dialled(fh, &bob) > 0;
    host.advance_until(&mut fh, &mut b1, Duration::from_secs(5), dials).await;
    assert!(host.exited.is_none(), "no exit while the call awaits its decision");

    let mut uas = bob.receive("INVITE").await;
    assert_eq!(worker_ordinals(uas.request()).0, "b1");
    uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    let call_ref = format!("b1|{late}|{}", dialog.local_tag());
    host.advance(&mut fh, &mut b1, Duration::from_secs(2)).await;

    let (out, exited_at) = host.exited.expect("the drain returned and the process exited");
    assert_eq!(out.exit, DrainExit::CaughtUp, "b2 holds the answered call: {out:?}");
    let decided = received + i64::try_from(SLOW_DECISION.as_millis()).unwrap();
    assert!(exited_at >= decided, "the exit waits for the decision: {exited_at} < {decided}");
    let grace = i64::try_from(BOUNDS.grace.as_millis()).unwrap();
    assert!(exited_at - t0 < grace, "and comes inside the grace: {}", exited_at - t0);

    proxy.set_health("b1", WorkerHealth::Dead);
    fh.advance(Duration::from_secs(1)).await;
    hangup(&mut dialog, &bob).await;
    fh.advance(Duration::from_secs(5)).await;
    assert_eq!(dialled(&fh, &bob), 1, "the callee is dialled once");
    assert_eq!(consults.load(Ordering::SeqCst), 1, "the decision is asked once");
    assert_eq!(rejections_to(&fh, &alice), 0, "the caller is answered");
    reboot_and_reclaim(&mut fh, &mut b1, &b2, "b1", &proxy).await;
    settle_to_one_cdr(&fh, &[&alice, &bob], &[&b1, &b2], &call_ref).await;
    fh.assert_sip_rfc_clean(name);
    fh.tear_down().await;
    drop(proxy);
}

#[tokio::test(start_paused = true)]
async fn a_force_deleted_worker_killed_with_a_decision_in_flight_leaves_its_call_to_the_backup() {
    let name = "drain-force-deleted-decision-in-flight";
    let mut fh = FailoverHarness::new(name, &["b1", "b2"]);
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let route = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.1", 5070));
    let (decision, consults) = CountedDecision::counting(route, SLOW_DECISION);
    let (proxy, mut b1, b2) = bring_up_deciding(&mut fh, decision).await;

    let forced = call_id_placed_on("b1", "forced");
    let invite = alice.invite(&bob).with_sdp(OFFER_SDP).through(proxy.addr());
    let mut call = invite.with_call_id(&forced).send().await;
    call.expect(100).await;
    fh.advance(Duration::from_millis(500)).await;

    fh.depart("b1");
    let mut drain = fh.begin_drain_pending(&b1, BOUNDS);
    fh.advance(Duration::from_secs(2)).await;
    assert!(drain.poll().is_none(), "no exit with the call awaiting its decision");
    fh.mark("b1", None, "crash", "SIGKILL two seconds after the force delete");
    b1.crash();
    drop(drain);

    let dials = |fh: &FailoverHarness| dialled(fh, &bob) > 0;
    let deadline = fh.now_ms() + 10_000;
    while !dials(&fh) && fh.now_ms() < deadline {
        fh.advance(Duration::from_millis(100)).await;
    }
    let mut uas = bob.receive("INVITE").await;
    assert_eq!(worker_ordinals(uas.request()).0, "b1", "the copy dials as the call's primary");
    uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    let call_ref = format!("b1|{forced}|{}", dialog.local_tag());
    hangup(&mut dialog, &bob).await;
    fh.advance(Duration::from_secs(5)).await;

    assert_eq!(dialled(&fh, &bob), 1, "the callee is dialled once");
    assert_eq!(consults.load(Ordering::SeqCst), 2, "b1's consult died with it; b2 asks again");
    assert_eq!(rejections_to(&fh, &alice), 0, "the caller is answered");
    settle_to_one_cdr(&fh, &[&alice, &bob], &[&b1, &b2], &call_ref).await;
    fh.assert_sip_rfc_clean(name);
    fh.tear_down().await;
    drop(proxy);
}
