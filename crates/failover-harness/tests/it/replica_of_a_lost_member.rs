//! **A primary lost with its node stays a member.** The node goes silent on
//! every plane with no reset and its process is gone with it; the orchestrator
//! flips its endpoint not ready and keeps it in the slice for as long as the
//! pod object exists, so no departure sweep runs. The proxy's dead verdict,
//! confirmed on the backup's own stream (ADR-0047 D1), reads it dead there,
//! and nothing from it arrives since. When a replica of such a primary reaches
//! its TTL, the backup's reap treats it as the replica of a departed primary:
//! a quiet call no node ended is ended there with its CDR (ADR-0055 §5), and a
//! call a takeover copy ended meanwhile is discharged with the CDR it deferred
//! (ADR-0047 D8). Nothing is sent on the wire.
//!
//! ```text
//!   established · P serves · B synchronized
//!   t0        P's node lost: replication and SIP silent, no reset
//!   t0+probe  the proxy reads P dead and tells B; B's stream confirms it
//!   t0+40 s   P's endpoint reads not ready; it never leaves the slice
//!   (t0+200 s alice ──BYE──▶ proxy ──▶ B: the takeover copy ends the call)
//!   TTL       B's reap writes the call's one CDR
//! ```
//!
//! Beyond the failover sweep: the reap of a replica whose primary is read dead
//! and not ready, a member to the end of the replica's TTL.

use std::time::Duration;

use failover_harness::{
    assert_call_fully_over, assert_call_fully_released, cookie_field, total_cdrs_for,
    FailoverHarness, ProxySut, ReplicatedB2buaSut, WorkerHealth,
};

use crate::discharged_call_dropped_by_its_primary::{establish, Established};
use crate::limiter_release_by_call::{
    limited_decision, replicated_call_ref, spawn_workers, LimiterRig,
};

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";
const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";

/// Past the replication idle bound (ADR-0045): a verdict on a primary whose
/// stream fell silent is confirmed within it.
const CONFIRMED_WITHIN: Duration = Duration::from_secs(3);
/// When the orchestrator flips the lost node's endpoint not ready, from the
/// loss.
const NOT_READY_AT: Duration = Duration::from_secs(40);
/// When the caller hangs up on the call a takeover copy then serves, from the
/// loss.
const BYE_AT: Duration = Duration::from_secs(200);

/// The latest verdict of the default probe.
fn probe_reads_dead_after() -> Duration {
    sip_proxy::health::HealthProbeConfig::default().verdict_within()
}

/// The ordinal of the worker that backs `primary`'s calls, of the two.
fn backup_of(primary: &str) -> &'static str {
    if primary == "b1" {
        "b2"
    } else {
        "b1"
    }
}

/// Lose `primary`'s node, `pri_ord`, at the current instant, t0: its
/// replication stream to the backup and its SIP plane go silent with no reset,
/// the proxy's probe reads it dead, the backup's stream confirms the verdict
/// at its idle bound, and the process is gone with the node. At t0 +
/// [`NOT_READY_AT`] its endpoint reads not ready, and it never leaves the
/// slice. Returns at t0 + [`NOT_READY_AT`].
async fn lose_the_node(
    fh: &mut FailoverHarness,
    proxy: &ProxySut,
    primary: &mut ReplicatedB2buaSut,
    pri_ord: &str,
) {
    let lost_at = fh.now_ms();
    fh.mark(pri_ord, None, "node-lost", "every plane silent, no reset");
    fh.partition(pri_ord, backup_of(pri_ord));
    fh.cut_signalling(pri_ord, primary.sip_addr());
    fh.advance(probe_reads_dead_after()).await;
    fh.mark(pri_ord, None, "health", "the proxy's probe reads it dead");
    proxy.set_health(pri_ord, WorkerHealth::Dead);
    fh.advance(CONFIRMED_WITHIN).await;
    primary.crash();
    let flip_at = lost_at + NOT_READY_AT.as_millis() as i64;
    fh.advance(Duration::from_millis((flip_at - fh.now_ms()) as u64)).await;
    fh.flap_not_ready(pri_ord);
    fh.advance(Duration::from_secs(1)).await;
}

/// What holds on `backup` before the TTL: the verdict on the lost primary
/// acted, the call stayed reactive, its replica is kept and no CDR is written.
async fn read_dead_and_kept(backup: &ReplicatedB2buaSut, call_ref: &str) {
    let metrics = backup.metrics();
    assert_eq!(metrics.dead_verdicts_taken_total(), 1, "the backup takes the proxy's verdict");
    assert_eq!(metrics.dead_verdicts_unconfirmed_total(), 0, "its stream confirms it");
    assert!(backup.holds_any_trace(call_ref).await, "the backup keeps the call's replica");
    assert_eq!(total_cdrs_for(&[backup], call_ref), 0, "and writes no CDR before the TTL");
}

/// A quiet call of the lost primary: no party speaks, no node takes it over.
/// At its replica's TTL the backup's reap ends it off the wire with its CDR,
/// the call's only one, and the parties' own hangups then meet no dialog
/// (RFC 3261 §12.2.2).
#[tokio::test(start_paused = true)]
async fn a_quiet_call_of_a_lost_member_is_reaped_with_its_cdr() {
    let Established {
        mut fh,
        alice,
        bob,
        proxy,
        mut w_b1,
        mut w_b2,
        pri_ord,
        call_ref,
        mut dialog,
    } = establish("quiet-call-of-a-lost-member").await;
    let (primary, backup) =
        if pri_ord == "b1" { (&mut w_b1, &mut w_b2) } else { (&mut w_b2, &mut w_b1) };
    lose_the_node(&mut fh, &proxy, primary, &pri_ord).await;
    let backup = &*backup;
    assert!(!backup.serves(&call_ref), "the quiet call stays reactive");
    read_dead_and_kept(backup, &call_ref).await;

    let reaped = fh
        .settle_lossy_cleanup(async || {
            backup.memory_clean() && !backup.holds_any_trace(&call_ref).await
        })
        .await;
    assert!(reaped, "the reap ends the call past the replica's TTL");
    assert!(alice.take_queued().await.is_none(), "nothing reaches the caller");
    assert!(bob.take_queued().await.is_none(), "nothing reaches the callee");
    assert_eq!(total_cdrs_for(&[backup], &call_ref), 1, "the reap writes the call's one CDR");

    let mut bye = dialog.bye().await;
    bye.expect(481).await;
    fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    assert_call_fully_released(&[&w_b1, &w_b2], &call_ref).await;
    drop(proxy);
}

/// A call of the lost primary that a party ends during its absence. The
/// call holds `[x, x, y]`; the caller's BYE at t0 + [`BYE_AT`] fails over to
/// the backup, whose takeover copy ends the call, releases its limiter key and
/// defers its CDR to the member primary. At the ended replica's TTL the
/// backup's reap discharges it with that CDR, and no ended call is counted
/// lost; the witnesses on `x` and `y` stay intact.
#[tokio::test(start_paused = true)]
async fn a_call_ended_during_a_members_loss_is_discharged_with_its_cdr_at_the_ttl() {
    let mut fh = FailoverHarness::new("call-ended-during-a-members-loss", &["b1", "b2"]);
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let rig = LimiterRig::serve().await;
    let (proxy, mut w_b1, mut w_b2) =
        spawn_workers(&mut fh, &rig, limited_decision(&["x", "x", "y"])).await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
    let mut uas = bob.receive("INVITE").await;
    let pri_ord = cookie_field(uas.request(), "w_pri").unwrap_or_default();
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    fh.advance(Duration::from_millis(500)).await;
    assert_eq!(rig.holds(), [2, 1, 0], "the call holds x twice and y");
    let backup_sut = if pri_ord == "b1" { &w_b2 } else { &w_b1 };
    let call_ref = replicated_call_ref(&fh, backup_sut, &pri_ord).await;

    let lost_at = fh.now_ms();
    let (primary, backup) =
        if pri_ord == "b1" { (&mut w_b1, &mut w_b2) } else { (&mut w_b2, &mut w_b1) };
    lose_the_node(&mut fh, &proxy, primary, &pri_ord).await;
    let backup = &*backup;
    let bye_at = lost_at + BYE_AT.as_millis() as i64;
    fh.advance(Duration::from_millis((bye_at - fh.now_ms()) as u64)).await;
    let creations_before = backup.metrics().creations_total();
    scenario_harness::callflow::hangup(&mut dialog, &bob).await;
    fh.advance(Duration::from_secs(1)).await;
    assert!(backup.metrics().creations_total() > creations_before, "the backup serves the BYE");
    assert_eq!(rig.holds(), [0, 0, 0], "the copy releases the call at its end");
    read_dead_and_kept(backup, &call_ref).await;

    let reaped = fh
        .settle_lossy_cleanup(async || {
            backup.memory_clean() && !backup.holds_any_trace(&call_ref).await
        })
        .await;
    assert!(reaped, "the reap frees the ended call past the replica's TTL");
    assert!(alice.take_queued().await.is_none(), "nothing reaches the caller");
    assert!(bob.take_queued().await.is_none(), "nothing reaches the callee");
    fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    assert_eq!(total_cdrs_for(&[backup], &call_ref), 1, "the reap writes the deferred CDR");
    assert_eq!(backup.metrics().repl_terminal_lost_total(), 0, "no ended call is lost");
    assert_eq!(rig.holds(), [0, 0, 0], "and frees nothing more: the witnesses are intact");
    rig.release_witnesses();
    assert_call_fully_over(&[&w_b1, &w_b2], &call_ref, &rig.store).await;
}
