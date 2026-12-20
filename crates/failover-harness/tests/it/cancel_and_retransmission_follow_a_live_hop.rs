//! **A CANCEL and a retransmission go where their transaction lives.** The
//! front proxy sends a CANCEL to the node its INVITE went to while that node
//! is alive (RFC 3261 §9.1, §16.10), and repeats a retransmission's target
//! only while that target is alive: a retransmission whose first copy went
//! to a node now dead is placed again by the call's cookie.
//!
//! ```text
//!   cancel   the proxy reads P dead (P keeps running) · the caller's
//!            re-INVITE → B, relayed to P, the callee's 100 · the proxy reads
//!            P alive again · the caller's CANCEL → B, relayed to P: 200 +
//!            487, the callee's side cancelled and its 487 ACKed
//!   rtx      the callee's 2xx to the initial INVITE replicates but never
//!            reaches the caller · P is killed, the peers are not told · the
//!            caller's INVITE retransmission → C, which answers the 2xx it
//!            holds; the caller's ACK reaches the callee once
//! ```
//!
//! Every cell ends with the caller's BYE, one CDR and clean memory.
//!
//! Beyond the failover sweep: a live primary read dead, a proxy that lost its memo, and where each
//! sends the copies.

use std::time::Duration;

use b2bua::decision::ScriptedDecisionEngine;
use failover_harness::{assert_call_ended, worker_ordinals, FailoverHarness, WorkerHealth};
use sip_message::Method;

use crate::departure_support::{bring_up_deciding, bring_up_reactive, placed, CountedDecision};
use crate::inflight_resend::{
    assert_not_taken_over, assert_taken_over_once, bring_up, establish, kill_serving_node,
    last_request_sent, reboot_and_reclaim, round_invites_sent_to, settle_to_one_cdr, split_mut,
    survivor_of, synchronized_call_ref, REOFFER, REPLICATE,
};

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";

const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";

/// How long the backup's stream takes to refute a told verdict on a live
/// primary: a frame from it after the verdict.
const REFUTED_WITHIN: Duration = Duration::from_millis(500);

/// The proxy misreads the primary dead while it holds the caller's INVITE
/// undecided; the caller's retransmission then follows the cookie to the
/// backup, which holds no answered record of the call and drops the copy
/// rather than dial a second call. The primary decides, dials the callee
/// once and answers the caller: one b-leg INVITE, one CDR. Told or not, the
/// false dead verdict leaves the undecided call alone (ADR-0047 D4).
#[tokio::test(start_paused = true)]
async fn a_retransmission_sent_to_the_backup_of_a_live_primary_dials_no_second_call() {
    retransmission_to_the_backup_of_a_live_primary(
        "retransmission-to-the-backup-of-a-live-primary",
        false,
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_dead_verdict_on_a_live_primary_leaves_its_undecided_call_alone() {
    retransmission_to_the_backup_of_a_live_primary("live-primary-read-dead-undecided", true).await;
}

async fn retransmission_to_the_backup_of_a_live_primary(name: &str, told: bool) {
    let mut fh = FailoverHarness::new(name, &["b1", "b2"]);
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let route = std::sync::Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.1", 5070));
    let (decision, _consults) = CountedDecision::counting(route, Duration::from_secs(3));
    let (mut proxy, w_b1, w_b2) = bring_up_deciding(&mut fh, decision).await;
    if !told {
        proxy.tell_no_dead_verdict();
    }

    // ── the caller hears nothing; the primary holds the INVITE undecided ────
    let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
    fh.cut_signalling("alice", alice.addr());
    let (pri_ord, call_ref) = placed(&fh, &w_b1, &w_b2).await;
    fh.mark(&pri_ord, None, "misread dead", "the proxy reads the live primary dead");
    proxy.set_health(&pri_ord, WorkerHealth::Dead);
    fh.restore_signalling("alice", alice.addr());

    // ── the caller's Timer A rung reaches the backup ────────────────────────
    let (wire, dst) = last_request_sent(&fh, alice.addr(), &Method::Invite);
    alice.try_send_datagram(&wire, dst).await.expect("the caller's re-send leaves");
    fh.advance(Duration::from_millis(200)).await;
    proxy.set_health(&pri_ord, WorkerHealth::Alive);

    // ── the primary decides and dials once; the caller is answered ──────────
    let mut uas = bob.receive_tolerating("INVITE", &["OPTIONS"]).await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive_tolerating("ACK", &["OPTIONS", "INVITE"]).await;
    fh.advance(Duration::from_secs(1)).await;
    assert_eq!(round_invites_sent_to(&fh, bob.addr(), OFFER), 1, "one b-leg INVITE");
    let survivor = survivor_of(&pri_ord, &w_b1, &w_b2);
    assert!(
        survivor.metrics().foreign_invite_copies_dropped_total() >= 1,
        "the backup dropped the copy"
    );
    assert_eq!(survivor.metrics().dead_verdicts_taken_total(), u64::from(told));
    assert_eq!(survivor.metrics().repl_takeover_hydrated_total(), 0, "the backup took nothing");
    scenario_harness::callflow::hangup(&mut dialog, &bob).await;
    let drained = fh.settle_terminal(async || w_b1.memory_clean() && w_b2.memory_clean()).await;
    assert!(drained, "the cluster drains the call");
    fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    assert_call_ended(&[&w_b1, &w_b2], &call_ref, 1, "the live primary alone ends the call").await;
    fh.assert_sip_rfc_clean(name);
    fh.tear_down().await;
    drop(proxy);
}

/// After the misread above, the primary reads alive again and relays the
/// callee's 180; the caller's CANCEL goes where its INVITE went, the live
/// primary, not to the backup the dropped retransmission was sent to. One
/// 487 reaches the caller and is ACKed; the backup takes nothing over, told
/// the false dead verdict or not.
#[tokio::test(start_paused = true)]
async fn a_cancel_after_a_misread_retransmission_goes_to_the_live_primary() {
    cancel_after_a_misread_retransmission("cancel-after-a-misread-retransmission", false).await;
}

#[tokio::test(start_paused = true)]
async fn a_cancel_after_a_told_misread_goes_to_the_live_primary() {
    cancel_after_a_misread_retransmission("cancel-after-a-told-misread", true).await;
}

async fn cancel_after_a_misread_retransmission(name: &str, told: bool) {
    let mut fh = FailoverHarness::new(name, &["b1", "b2"]);
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let route = std::sync::Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.1", 5070));
    let (decision, _consults) = CountedDecision::counting(route, Duration::from_secs(3));
    let (mut proxy, w_b1, w_b2) = bring_up_deciding(&mut fh, decision).await;
    if !told {
        proxy.tell_no_dead_verdict();
    }

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
    fh.cut_signalling("alice", alice.addr());
    let (pri_ord, call_ref) = placed(&fh, &w_b1, &w_b2).await;
    proxy.set_health(&pri_ord, WorkerHealth::Dead);
    fh.restore_signalling("alice", alice.addr());
    let (wire, dst) = last_request_sent(&fh, alice.addr(), &Method::Invite);
    alice.try_send_datagram(&wire, dst).await.expect("the caller's re-send leaves");
    fh.advance(Duration::from_millis(200)).await;
    proxy.set_health(&pri_ord, WorkerHealth::Alive);
    let survivor = survivor_of(&pri_ord, &w_b1, &w_b2);
    let hydrated = survivor.metrics().repl_takeover_hydrated_total();

    let mut uas = bob.receive_tolerating("INVITE", &["OPTIONS"]).await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    fh.advance(Duration::from_millis(500)).await;
    let mut cancel = call.cancel().await;
    cancel.expect(200).await;
    bob.receive_absorbing("CANCEL", &["INVITE", "OPTIONS"]).await.respond(200, "OK").await;
    uas.respond(487, "Request Terminated").await;
    call.expect(487).await;
    bob.receive_absorbing("ACK", &["INVITE", "OPTIONS"]).await;
    fh.advance(Duration::from_secs(5)).await;

    let finals: std::collections::HashSet<_> = fh
        .sip_entries()
        .into_iter()
        .filter(|e| e.to == alice.addr() && e.opens_with("SIP/2.0 487"))
        .map(|e| e.raw)
        .collect();
    assert_eq!(finals.len(), 1, "one 487 reaches the caller");
    assert_eq!(
        survivor.metrics().repl_takeover_hydrated_total(),
        hydrated,
        "the backup took nothing over"
    );
    assert_eq!(survivor.metrics().dead_verdicts_taken_total(), u64::from(told));
    let drained = fh.settle_terminal(async || w_b1.memory_clean() && w_b2.memory_clean()).await;
    assert!(drained, "the cluster drains the call");
    fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    assert_call_ended(&[&w_b1, &w_b2], &call_ref, 1, "the live primary alone ends the call").await;
    fh.assert_sip_rfc_clean(name);
    fh.tear_down().await;
    drop(proxy);
}

/// The answered call's 2xx is lost on its way to the caller and its node is
/// killed; the front proxy restarts and has no memo of the INVITE, so the
/// caller's retransmission is placed afresh on the backup with a cookie of
/// its own. The backup holds the call's answered replica: it answers the
/// copy with the replicated 2xx and dials the callee no second time.
#[tokio::test(start_paused = true)]
async fn a_retransmission_placed_afresh_on_the_backup_draws_the_replicated_2xx() {
    let name = "retransmission-placed-afresh-on-the-backup";
    let mut fh = FailoverHarness::new(name, &["b1", "b2"]);
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let (proxy, mut w_b1, mut w_b2) = bring_up_reactive(&mut fh).await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
    fh.cut_signalling("alice", alice.addr());
    let mut uas = bob.receive("INVITE").await;
    let (pri_ord, _bak) = worker_ordinals(uas.request());
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    fh.advance(REPLICATE).await;
    let call_ref = survivor_of(&pri_ord, &w_b1, &w_b2)
        .scan_one_backed_up(&pri_ord)
        .await
        .expect("the answered call replicated");

    // ── P is killed; the front proxy restarts and its memo is lost ──────────
    let (primary, survivor) = split_mut(&pri_ord, &mut w_b1, &mut w_b2);
    let hydrated_before = kill_serving_node(&mut fh, primary, survivor, &pri_ord, &proxy).await;
    drop(proxy);
    fh.advance(Duration::from_millis(10)).await;
    let proxy = crate::departure_support::spawn_front_proxy(&fh).await;
    proxy.set_health(&pri_ord, WorkerHealth::Dead);
    fh.restore_signalling("alice", alice.addr());

    // ── the caller's re-send is placed afresh on the backup ─────────────────
    let (wire, dst) = last_request_sent(&fh, alice.addr(), &Method::Invite);
    alice.try_send_datagram(&wire, dst).await.expect("the caller's re-send leaves");
    call.expect(200).await;
    assert_taken_over_once(survivor_of(&pri_ord, &w_b1, &w_b2), hydrated_before);
    let mut dialog = call.ack().await;
    bob.receive_tolerating("ACK", &["INVITE"]).await;
    fh.advance(Duration::from_secs(4)).await;
    assert_eq!(round_invites_sent_to(&fh, bob.addr(), OFFER), 1, "one b-leg INVITE");

    scenario_harness::callflow::hangup(&mut dialog, &bob).await;
    fh.advance(Duration::from_secs(60)).await;
    let (primary, survivor) = split_mut(&pri_ord, &mut w_b1, &mut w_b2);
    reboot_and_reclaim(&mut fh, primary, survivor, &pri_ord, &proxy).await;
    settle_to_one_cdr(&fh, &[&alice, &bob], &[&w_b1, &w_b2], &call_ref).await;
    fh.tear_down().await;
    drop(proxy);
}

/// The caller's CANCEL of a re-INVITE round goes where the round went, the
/// backup the proxy routed it to while it read the primary dead, though the
/// proxy reads the primary alive again by then. The backup's stream hears the
/// primary, so it relays both to the primary, where the round's transaction
/// lives: the primary cancels the round and nothing is taken over. Timing
/// axis: the round leaves at the verdict, so the backup holds it while its
/// stream is asked to confirm the verdict and relays it once the primary's
/// next frame refutes it. The backup's server transaction sends its 100
/// meanwhile, so the caller hears two, the backup's and the primary's, the
/// audit recording the second as explained (ADR-0055 §11).
#[tokio::test(start_paused = true)]
async fn a_cancel_follows_its_reinvite_to_the_backup_which_relays_both_to_the_primary() {
    let name = "cancel-follows-its-reinvite-to-the-backup";
    let mut fh = FailoverHarness::new(name, &["b1", "b2"]);
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let (proxy, w_b1, w_b2) = bring_up(&mut fh).await;
    let (mut dialog, pri_ord) = establish(&fh, &alice, &bob, &proxy).await;
    let call_ref = synchronized_call_ref(&pri_ord, &w_b1, &w_b2).await;
    let backup = survivor_of(&pri_ord, &w_b1, &w_b2);
    let hydrated_before = backup.metrics().repl_takeover_hydrated_total();
    let relayed_before = backup.metrics().routed_relayed_total();

    fh.mark(&pri_ord, None, "misread dead", "the proxy reads the running primary dead");
    proxy.set_health(&pri_ord, WorkerHealth::Dead);
    let mut reinvite = dialog.reinvite(Some(REOFFER)).await;
    reinvite.expect(100).await;
    let mut at_bob = bob.receive("INVITE").await;
    at_bob.respond(100, "Trying").await;
    fh.advance(REFUTED_WITHIN).await;
    assert_eq!(backup.metrics().dead_verdicts_unconfirmed_total(), 1, "the stream refuted it");
    fh.advance(REPLICATE).await;
    assert_not_taken_over(backup, hydrated_before, &call_ref);
    let relayed_round = backup.metrics().routed_relayed_total();
    assert!(relayed_round > relayed_before, "the backup relays the round to the primary");

    // ── the proxy reads P alive again; the caller CANCELs the round ─────────
    fh.mark(&pri_ord, None, "alive", "the proxy reads the primary alive again");
    proxy.set_health(&pri_ord, WorkerHealth::Alive);
    let mut cancel = reinvite.cancel().await;
    cancel.expect(200).await;
    bob.receive_absorbing("CANCEL", &["INVITE"]).await.respond(200, "OK").await;
    at_bob.respond(487, "Request Terminated").await;
    reinvite.expect(487).await;
    bob.receive_absorbing("ACK", &["INVITE"]).await;
    let cancels_to_backup = fh
        .sip_entries()
        .iter()
        .filter(|e| e.to == backup.sip_addr() && e.delivered && e.opens_with("CANCEL "))
        .count();
    assert!(cancels_to_backup >= 1, "the proxy sends the CANCEL where its re-INVITE went");
    assert!(backup.metrics().routed_relayed_total() > relayed_round, "the backup relays it");
    assert_not_taken_over(backup, hydrated_before, &call_ref);
    assert_eq!(round_invites_sent_to(&fh, bob.addr(), REOFFER), 1, "one b-leg INVITE");

    // ── the call lives on and is hung up ─────────────────────────────────────
    fh.advance(Duration::from_secs(1)).await;
    scenario_harness::callflow::hangup(&mut dialog, &bob).await;
    settle_to_one_cdr(&fh, &[&alice, &bob], &[&w_b1, &w_b2], &call_ref).await;
    fh.tear_down().await;
    drop(proxy);
}

/// The caller's initial INVITE retransmitted after its node was killed
/// unannounced reaches the backup, which answers it with the replicated 2xx.
#[tokio::test(start_paused = true)]
async fn an_initial_invite_retransmitted_after_an_unannounced_kill_draws_the_replicated_2xx() {
    let name = "initial-invite-retransmitted-after-a-kill";
    let mut fh = FailoverHarness::new(name, &["b1", "b2"]);
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let (proxy, mut w_b1, mut w_b2) = bring_up_reactive(&mut fh).await;

    // ── the caller hears nothing: her 100 and her 2xx are lost ───────────────
    let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
    fh.cut_signalling("alice", alice.addr());
    let mut uas = bob.receive("INVITE").await;
    let (pri_ord, _bak) = worker_ordinals(uas.request());
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    fh.advance(REPLICATE).await;
    let call_ref = survivor_of(&pri_ord, &w_b1, &w_b2)
        .scan_one_backed_up(&pri_ord)
        .await
        .expect("the answered call replicated");

    // ── P is killed, the peers are not told ─────────────────────────────────
    let (primary, survivor) = split_mut(&pri_ord, &mut w_b1, &mut w_b2);
    let hydrated_before = kill_serving_node(&mut fh, primary, survivor, &pri_ord, &proxy).await;
    fh.restore_signalling("alice", alice.addr());
    assert_not_taken_over(survivor_of(&pri_ord, &w_b1, &w_b2), hydrated_before, &call_ref);

    // ── the caller's Timer A rung reaches the backup ────────────────────────
    let (wire, dst) = last_request_sent(&fh, alice.addr(), &Method::Invite);
    alice.try_send_datagram(&wire, dst).await.expect("the caller's re-send leaves");
    call.expect(200).await;
    assert_taken_over_once(survivor_of(&pri_ord, &w_b1, &w_b2), hydrated_before);
    let mut dialog = call.ack().await;
    bob.receive_tolerating("ACK", &["INVITE"]).await;

    // ── the caller hangs up; the primary returns and meets the record ───────
    fh.advance(Duration::from_secs(4)).await;
    scenario_harness::callflow::hangup(&mut dialog, &bob).await;
    fh.advance(Duration::from_secs(60)).await;
    let (primary, survivor) = split_mut(&pri_ord, &mut w_b1, &mut w_b2);
    reboot_and_reclaim(&mut fh, primary, survivor, &pri_ord, &proxy).await;
    settle_to_one_cdr(&fh, &[&alice, &bob], &[&w_b1, &w_b2], &call_ref).await;
    fh.tear_down().await;
    drop(proxy);
}

/// Routes to bob with a callback context, subscribed to its maximum
/// duration's release event; answers the release consult after
/// [`RELEASE_DELAY`] with the local teardown.
struct SlowRelease;

/// The call's maximum duration, which raises the release consult.
const MAX_DURATION_MS: i64 = 2_000;
/// How long the release consult takes: past the misread.
const RELEASE_DELAY: Duration = Duration::from_secs(1);

#[async_trait::async_trait]
impl b2bua::decision::CallDecisionEngine for SlowRelease {
    async fn new_call(
        &self,
        _req: b2bua::decision::NewCallRequest,
    ) -> Result<b2bua::decision::NewCallResponse, b2bua::decision::CallDecisionError> {
        let mut route = b2bua::decision::test_adapter::route_to("127.0.0.1", 5070);
        route.new_ruri = None;
        route.callback_context = Some("ctx".into());
        route.features.platform.max_duration_ms = MAX_DURATION_MS;
        route.subscriptions = vec![call::ReleaseEventKind::MaxCallDuration];
        Ok(b2bua::decision::NewCallResponse::Route(route))
    }

    async fn call_failure(
        &self,
        _req: b2bua::decision::CallFailureRequest,
    ) -> Result<b2bua::decision::CallFailureResponse, b2bua::decision::CallDecisionError> {
        Ok(b2bua::decision::CallFailureResponse::Relay { label: None })
    }

    async fn call_refer(
        &self,
        _req: b2bua::decision::CallReferRequest,
    ) -> Result<b2bua::decision::CallReferResponse, b2bua::decision::CallDecisionError> {
        Err(b2bua::decision::CallDecisionError::Unavailable("no transfer here".into()))
    }

    async fn call_release(
        &self,
        _req: b2bua::decision::CallReleaseRequest,
    ) -> Result<b2bua::decision::CallReleaseResponse, b2bua::decision::CallDecisionError> {
        tokio::time::sleep(RELEASE_DELAY).await;
        Ok(b2bua::decision::CallReleaseResponse::Release {
            label: None,
            service_ext: Default::default(),
            headers: Vec::new(),
        })
    }
}

/// The proxy reads the live primary dead, and tells the backup, while the
/// primary awaits its release consult's answer on the established call; it
/// reads it alive again 200 ms later. The replication stream from the
/// primary stays open, so the backup takes nothing over; the primary takes
/// the answer and ends the call: one teardown, nothing asked twice, one CDR
/// (ADR-0047 D1).
#[tokio::test(start_paused = true)]
async fn a_told_misread_while_the_primary_awaits_an_outside_answer_asks_nothing_twice() {
    let name = "told-misread-awaiting-an-outside-answer";
    let mut fh = FailoverHarness::new(name, &["b1", "b2"]);
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let (proxy, w_b1, w_b2) = bring_up_deciding(&mut fh, std::sync::Arc::new(SlowRelease)).await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
    let mut uas = bob.receive("INVITE").await;
    let (pri_ord, _bak) = worker_ordinals(uas.request());
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let _dialog = call.ack().await;
    bob.receive("ACK").await;
    let (_, call_ref) = placed(&fh, &w_b1, &w_b2).await;

    // The maximum duration fires and its consult is in flight.
    fh.advance(Duration::from_millis(u64::try_from(MAX_DURATION_MS).unwrap() + 200)).await;
    let survivor = survivor_of(&pri_ord, &w_b1, &w_b2);
    let hydrated = survivor.metrics().repl_takeover_hydrated_total();
    proxy.set_health(&pri_ord, WorkerHealth::Dead);
    fh.advance(Duration::from_millis(200)).await;
    proxy.set_health(&pri_ord, WorkerHealth::Alive);

    alice.receive_absorbing("BYE", &["OPTIONS"]).await.respond(200, "OK").await;
    bob.receive_absorbing("BYE", &["OPTIONS"]).await.respond(200, "OK").await;
    fh.advance(Duration::from_secs(30)).await;
    assert_eq!(
        survivor.metrics().repl_takeover_hydrated_total(),
        hydrated,
        "the backup took nothing over, past the consult's deadline too"
    );
    assert_eq!(survivor.metrics().dead_verdicts_taken_total(), 1);
    assert_eq!(survivor.metrics().dead_verdicts_unconfirmed_total(), 1, "the stream stayed open");
    let drained = fh.settle_terminal(async || w_b1.memory_clean() && w_b2.memory_clean()).await;
    assert!(drained, "the cluster drains the call");
    fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    assert_call_ended(&[&w_b1, &w_b2], &call_ref, 1, "the live primary alone ends the call").await;
    fh.assert_sip_rfc_clean(name);
    fh.tear_down().await;
    drop(proxy);
}

/// The proxy reads the live primary dead, and tells the backup, while the
/// callee holds its answer to the caller's INFO the primary relayed; it reads
/// it alive again 200 ms later. The replication stream from the primary
/// stays open, so the backup takes nothing over; the primary relays the
/// callee's 200: one INFO to the callee, one 200 to the caller, one CDR
/// (ADR-0047 D1).
#[tokio::test(start_paused = true)]
async fn a_told_misread_while_the_primary_relays_an_in_dialog_request_relays_it_once() {
    let name = "told-misread-relaying-an-info";
    let mut fh = FailoverHarness::new(name, &["b1", "b2"]);
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let route = std::sync::Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.1", 5070));
    let (proxy, w_b1, w_b2) = bring_up_deciding(&mut fh, route).await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
    let mut uas = bob.receive("INVITE").await;
    let (pri_ord, _bak) = worker_ordinals(uas.request());
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    fh.advance(REPLICATE).await;
    let call_ref = synchronized_call_ref(&pri_ord, &w_b1, &w_b2).await;

    let mut info = dialog.request(sip_message::generators::InDialogMethod::Info, None).await;
    let mut relayed = bob.receive("INFO").await;
    let survivor = survivor_of(&pri_ord, &w_b1, &w_b2);
    let hydrated = survivor.metrics().repl_takeover_hydrated_total();
    proxy.set_health(&pri_ord, WorkerHealth::Dead);
    fh.advance(Duration::from_millis(200)).await;
    proxy.set_health(&pri_ord, WorkerHealth::Alive);
    fh.advance(Duration::from_millis(100)).await;
    relayed.respond(200, "OK").await;
    info.expect(200).await;

    fh.advance(Duration::from_secs(40)).await;
    let infos: std::collections::HashSet<_> = fh
        .sip_entries()
        .into_iter()
        .filter(|e| e.to == bob.addr() && e.opens_with("INFO "))
        .map(|e| e.raw)
        .collect();
    assert_eq!(infos.len(), 1, "the callee is sent one INFO, its repeats the primary's own");
    assert_eq!(
        survivor.metrics().repl_takeover_hydrated_total(),
        hydrated,
        "the backup took nothing over, past the relay's Timer F too"
    );
    assert_eq!(survivor.metrics().dead_verdicts_unconfirmed_total(), 1, "the stream stayed open");
    scenario_harness::callflow::hangup(&mut dialog, &bob).await;
    let drained = fh.settle_terminal(async || w_b1.memory_clean() && w_b2.memory_clean()).await;
    assert!(drained, "the cluster drains the call");
    fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    assert_call_ended(&[&w_b1, &w_b2], &call_ref, 1, "the live primary alone ends the call").await;
    fh.assert_sip_rfc_clean(name);
    fh.tear_down().await;
    drop(proxy);
}
