//! **A primary lost with its node stays a member.** The node goes silent on
//! every plane with no reset and its process is gone with it; the orchestrator
//! flips its endpoint not ready and keeps it in the slice for as long as the
//! pod object exists, so no departure sweep runs. The proxy's dead verdict,
//! confirmed on the backup's own stream (ADR-0047 D1), reads it dead there,
//! and nothing from it arrives since. When a replica of such a primary reaches
//! its TTL, the backup's reap treats it as the replica of a departed primary:
//! a quiet call no node ended is ended there with its CDR (ADR-0055 §5), and a
//! call a takeover copy ended meanwhile is discharged with the CDR it deferred
//! (ADR-0047 D8). Nothing is sent on the wire. A primary that still reads
//! ready, that was heard from since its verdict, or whose pod was replaced,
//! may still hold its call, or its replacement may: its quiet call's replica
//! is evicted silently, as for any member.
//!
//! ```text
//!   established · P serves · B synchronized
//!   t0        P's node lost: replication and SIP silent, no reset
//!   t0+probe  the proxy reads P dead and tells B; B's stream confirms it
//!   t0+40 s   P's endpoint reads not ready; it never leaves the slice
//!   (t0+200 s alice ──BYE──▶ proxy ──▶ B: the takeover copy ends the call)
//!   (t0+540 s P's pod replaced: P' reclaims the call, B lists it not ready)
//!   TTL       B's reap writes the call's one CDR (none once P' reclaimed it)
//! ```
//!
//! Beyond the failover sweep: the reap of a replica whose primary is read dead
//! and not ready, a member to the end of the replica's TTL.

use std::time::Duration;

use b2bua::metrics::ReapedReplica;
use call_limiter::LimiterConfig;
use failover_harness::{
    assert_call_fully_over, assert_call_fully_released, cookie_field, total_cdrs_for,
    FailoverHarness, PeerLink, ProxySut, ReplicatedB2buaSut, WorkerHealth,
    LEASE_OUTLIVING_THE_REPLICA_TTL,
};

use scenario_harness::{Agent, Dialog};

use crate::discharged_call_dropped_by_its_primary::{establish, hang_up_and_settle, Established};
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
/// When the replication link from a primary not ready heals for a moment, from
/// its loss.
const HEARD_AT: Duration = Duration::from_secs(100);
/// When the lost primary's pod is replaced, from its loss: a minute and more
/// before the backup's reap meets the quiet call's replica past its TTL.
const REPLACED_AT: Duration = Duration::from_secs(540);
/// How long a released set is watched: the key's fence of one lease (120 s)
/// and two refresh periods (40 s each) more, with a margin.
const RELEASED_WATCHED: Duration = Duration::from_secs(220);
/// How long a quiet call's set is watched counted: three leases (120 s each),
/// short of the replica TTL (600 s).
const COUNTED_WATCHED: Duration = Duration::from_secs(360);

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
    let lost_at = silence_the_node(fh, proxy, primary, pri_ord).await;
    primary.crash();
    flip_not_ready(fh, pri_ord, lost_at).await;
}

/// Silence `primary`'s node, `pri_ord`, at the current instant, t0, its
/// process still running: its replication stream to the backup and its SIP
/// plane go silent with no reset, the proxy's probe reads it dead, and the
/// backup's stream confirms the verdict at its idle bound. Returns t0.
async fn silence_the_node(
    fh: &mut FailoverHarness,
    proxy: &ProxySut,
    primary: &ReplicatedB2buaSut,
    pri_ord: &str,
) -> i64 {
    let lost_at = fh.now_ms();
    fh.mark(pri_ord, None, "node-lost", "every plane silent, no reset");
    fh.partition(pri_ord, backup_of(pri_ord));
    fh.cut_signalling(pri_ord, primary.sip_addr());
    fh.advance(probe_reads_dead_after()).await;
    fh.mark(pri_ord, None, "health", "the proxy's probe reads it dead");
    proxy.set_health(pri_ord, WorkerHealth::Dead);
    fh.advance(CONFIRMED_WITHIN).await;
    lost_at
}

/// At `lost_at` + [`NOT_READY_AT`], flip `pri_ord`'s endpoint not ready; it
/// never leaves the slice. Returns a second later.
async fn flip_not_ready(fh: &mut FailoverHarness, pri_ord: &str, lost_at: i64) {
    let flip_at = lost_at + NOT_READY_AT.as_millis() as i64;
    fh.advance(Duration::from_millis((flip_at - fh.now_ms()) as u64)).await;
    fh.flap_not_ready(pri_ord);
    fh.advance(Duration::from_secs(1)).await;
}

/// What holds on `backup` before the TTL: the verdict on the lost primary
/// `pri_ord` acted, its membership view keeps the primary not ready, the call
/// stayed reactive, its replica is kept and no CDR is written.
async fn read_dead_and_kept(backup: &ReplicatedB2buaSut, pri_ord: &str, call_ref: &str) {
    let metrics = backup.metrics();
    assert_eq!(metrics.dead_verdicts_taken_total(), 1, "the backup takes the proxy's verdict");
    assert_eq!(metrics.dead_verdicts_unconfirmed_total(), 0, "its stream confirms it");
    assert_eq!(backup.peer_link(pri_ord), PeerLink::Kept, "it keeps the primary, not ready");
    assert!(backup.holds_any_trace(call_ref).await, "the backup keeps the call's replica");
    assert_eq!(total_cdrs_for(&[backup], call_ref), 0, "and writes no CDR before the TTL");
}

/// The replicas `backup`'s reap discharged because their primary is read dead
/// and not ready: (ghosts, deferred terminals).
fn read_dead_reaps(backup: &ReplicatedB2buaSut) -> (u64, u64) {
    let metrics = backup.metrics();
    (
        metrics.read_dead_reaps_total(ReapedReplica::Ghost),
        metrics.read_dead_reaps_total(ReapedReplica::DeferredTerminal),
    )
}

/// Pump `fh` a second at a time, up to the replica TTL and a margin, the
/// `rig`'s witnesses refreshed at each look, until `backup` holds no trace of
/// `call_ref`: the instant of the last look that still found one and of the
/// first that found none; `None` when one stays.
async fn reap_window(
    fh: &FailoverHarness,
    rig: &LimiterRig,
    backup: &ReplicatedB2buaSut,
    call_ref: &str,
) -> Option<(i64, i64)> {
    let held_at = std::cell::Cell::new(None);
    let gone = fh
        .pump_until(Duration::from_secs(1), Duration::from_secs(720), async || {
            rig.refresh_witnesses();
            let gone = backup.memory_clean() && !backup.holds_any_trace(call_ref).await;
            if !gone {
                held_at.set(Some(fh.now_ms()));
            }
            gone
        })
        .await;
    gone.then_some((held_at.get()?, fh.now_ms()))
}

/// A call established through the proxy, holding `[x, x, y]` on the limiter
/// rig, its replica applied at the backup.
struct Counted {
    fh: FailoverHarness,
    alice: Agent,
    bob: Agent,
    rig: LimiterRig,
    proxy: ProxySut,
    w_b1: ReplicatedB2buaSut,
    w_b2: ReplicatedB2buaSut,
    pri_ord: String,
    call_ref: String,
    dialog: Dialog,
}

/// Establish a [`Counted`] call in a harness named `name`, on a limiter rig
/// of lease `cfg`.
async fn establish_counted(name: &str, cfg: LimiterConfig) -> Counted {
    let mut fh = FailoverHarness::new(name, &["b1", "b2"]);
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let rig = LimiterRig::serve_with(&fh, cfg).await;
    let (proxy, w_b1, w_b2) =
        spawn_workers(&mut fh, &rig, limited_decision(&["x", "x", "y"])).await;
    let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
    let mut uas = bob.receive("INVITE").await;
    let pri_ord = cookie_field(uas.request(), "w_pri").unwrap_or_default();
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let dialog = call.ack().await;
    bob.receive("ACK").await;
    fh.advance(Duration::from_millis(500)).await;
    assert_eq!(rig.holds(), [2, 1, 0], "the call holds x twice and y");
    let backup = if pri_ord == "b1" { &w_b2 } else { &w_b1 };
    let call_ref = replicated_call_ref(&fh, backup, &pri_ord).await;
    Counted { fh, alice, bob, rig, proxy, w_b1, w_b2, pri_ord, call_ref, dialog }
}

/// A quiet call of the lost primary: no party speaks, no node takes it over.
/// At its replica's TTL the backup's reap ends it off the wire with its CDR,
/// the call's only one, ending at the reap's instant: no node knows when the
/// call really ended. Under the production lease (120 s) its limiter set
/// stays counted to the reap, the backup refreshing it (ADR-0040 decision 7),
/// and the reap's end releases it: no set lapses. The parties' own hangups
/// then meet no dialog (RFC 3261 §12.2.2).
#[tokio::test(start_paused = true)]
async fn a_quiet_call_of_a_lost_member_is_reaped_with_its_cdr() {
    let Counted {
        mut fh,
        alice,
        bob,
        rig,
        proxy,
        mut w_b1,
        mut w_b2,
        pri_ord,
        call_ref,
        mut dialog,
    } = establish_counted("quiet-call-of-a-lost-member", LimiterConfig::default()).await;
    let (primary, backup) =
        if pri_ord == "b1" { (&mut w_b1, &mut w_b2) } else { (&mut w_b2, &mut w_b1) };
    lose_the_node(&mut fh, &proxy, primary, &pri_ord).await;
    let backup = &*backup;
    assert!(!backup.serves(&call_ref), "the quiet call stays reactive");
    read_dead_and_kept(backup, &pri_ord, &call_ref).await;

    let lapsed = fh
        .pump_until(Duration::from_secs(10), COUNTED_WATCHED, async || {
            rig.refresh_witnesses();
            rig.holds() != [2, 1, 0]
        })
        .await;
    assert!(!lapsed, "the quiet call stays counted past the lease: {:?}", rig.holds());
    assert_eq!(rig.store.stats().lease_expired_calls, 0, "no set lapsed");

    let (held_at, gone_at) = reap_window(&fh, &rig, backup, &call_ref)
        .await
        .expect("the reap ends the call past its TTL");
    fh.advance(Duration::from_secs(1)).await;
    assert_eq!(rig.holds(), [0, 0, 0], "the reap's end releases the call's set");
    assert_eq!(rig.store.stats().lease_expired_calls, 0, "released, not lapsed");
    assert!(alice.take_queued().await.is_none(), "nothing reaches the caller");
    assert!(bob.take_queued().await.is_none(), "nothing reaches the callee");
    assert_eq!(total_cdrs_for(&[backup], &call_ref), 1, "the reap writes the call's one CDR");
    assert_eq!(read_dead_reaps(backup), (1, 0), "counted as one ghost of a read-dead primary");
    let ended_at = backup.cdr_records()[0].terminated_at;
    assert!(
        held_at < ended_at && ended_at <= gone_at,
        "the CDR ends at the reap's instant, in ({held_at}, {gone_at}], not {ended_at}"
    );

    let mut bye = dialog.bye().await;
    bye.expect(481).await;
    fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    rig.release_witnesses();
    assert_call_fully_over(&[&w_b1, &w_b2], &call_ref, &rig.store).await;
    fh.tear_down().await;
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
    let Counted {
        mut fh,
        alice,
        bob,
        rig,
        proxy,
        mut w_b1,
        mut w_b2,
        pri_ord,
        call_ref,
        mut dialog,
    } = establish_counted("call-ended-during-a-members-loss", LEASE_OUTLIVING_THE_REPLICA_TTL)
        .await;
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
    read_dead_and_kept(backup, &pri_ord, &call_ref).await;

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
    assert_eq!(read_dead_reaps(backup), (0, 1), "counted as one deferred terminal");
    assert_eq!(backup.metrics().repl_terminal_lost_total(), 0, "no ended call is lost");
    assert_eq!(rig.holds(), [0, 0, 0], "and frees nothing more: the witnesses are intact");
    rig.release_witnesses();
    assert_call_fully_over(&[&w_b1, &w_b2], &call_ref, &rig.store).await;
    fh.tear_down().await;
}

/// A primary read dead that still reads ready: the replication link from it
/// to its backup is cut while it serves its call, and the proxy misreads it
/// dead for a moment. The backup's stream confirms the verdict, and no frame
/// crosses the cut to clear it, but the primary's endpoint never reads not
/// ready, so at the replica's TTL the backup evicts the quiet call's replica
/// silently, as for any member that holds its call. The primary's keepalives
/// are answered throughout; once the link heals, the caller's BYE ends the
/// call there, with its one CDR.
#[tokio::test(start_paused = true)]
async fn a_primary_read_dead_that_reads_ready_keeps_its_call_past_the_ttl() {
    let Established { mut fh, alice, bob, proxy, w_b1, w_b2, pri_ord, call_ref, mut dialog } =
        establish("primary-read-dead-reading-ready").await;
    let backup = if pri_ord == "b1" { &w_b2 } else { &w_b1 };
    fh.partition(&pri_ord, backup_of(&pri_ord));
    fh.advance(probe_reads_dead_after()).await;
    fh.mark(&pri_ord, None, "health", "the proxy misreads it dead");
    proxy.set_health(&pri_ord, WorkerHealth::Dead);
    fh.advance(CONFIRMED_WITHIN).await;
    let metrics = backup.metrics();
    assert_eq!(metrics.dead_verdicts_taken_total(), 1, "the backup takes the proxy's verdict");
    assert_eq!(metrics.dead_verdicts_unconfirmed_total(), 0, "its stream confirms it");
    assert_eq!(backup.peer_link(&pri_ord), PeerLink::Active, "the primary reads ready");
    fh.mark(&pri_ord, None, "health", "the proxy reads it alive again");
    proxy.set_health(&pri_ord, WorkerHealth::Alive);

    let reaped = fh
        .pump_until(Duration::from_secs(2), Duration::from_secs(720), async || {
            if let Some(mut t) = alice.try_receive_tolerating("OPTIONS", &[]).await {
                t.respond(200, "OK").await;
            }
            if let Some(mut t) = bob.try_receive_tolerating("OPTIONS", &[]).await {
                t.respond(200, "OK").await;
            }
            backup.memory_clean() && !backup.holds_any_trace(&call_ref).await
        })
        .await;
    assert!(reaped, "the backup's replica is evicted past its TTL");
    assert_eq!(total_cdrs_for(&[backup], &call_ref), 0, "silently: the primary holds the call");
    assert_eq!(read_dead_reaps(backup), (0, 0), "nothing discharged for a read-dead primary");

    fh.heal(&pri_ord, backup_of(&pri_ord));
    fh.advance(Duration::from_secs(3)).await;
    let (drained, cdrs) =
        hang_up_and_settle(&fh, &alice, &bob, &mut dialog, &[&w_b1, &w_b2], &call_ref).await;
    assert!(drained, "the primary ends the call");
    assert_eq!(cdrs, 1, "with the call's one CDR");
    assert_call_fully_released(&[&w_b1, &w_b2], &call_ref).await;
    fh.tear_down().await;
    drop(proxy);
}

/// A primary read dead that still serves its call ends it: the replication
/// link to its backup is cut, the proxy misreads the primary dead for a
/// moment, and the backup's stream confirms the verdict. The caller's BYE
/// reaches the primary, which ends the call with its one CDR and releases its
/// limiter key; the end never crosses the cut, so the backup's replica reads
/// the call live. Its refresh of the read-dead primary's calls never re-creates
/// the released set, past the key's fence ([`RELEASED_WATCHED`]).
#[tokio::test(start_paused = true)]
async fn a_call_its_primary_ended_behind_a_cut_stays_released() {
    let Counted { mut fh, alice, bob, rig, proxy, w_b1, w_b2, pri_ord, call_ref, mut dialog } =
        establish_counted("call-ended-behind-a-cut", LimiterConfig::default()).await;
    let backup = if pri_ord == "b1" { &w_b2 } else { &w_b1 };
    fh.partition(&pri_ord, backup_of(&pri_ord));
    fh.advance(probe_reads_dead_after()).await;
    fh.mark(&pri_ord, None, "health", "the proxy misreads it dead");
    proxy.set_health(&pri_ord, WorkerHealth::Dead);
    fh.advance(CONFIRMED_WITHIN).await;
    assert_eq!(backup.metrics().dead_verdicts_taken_total(), 1, "the backup reads it dead");
    fh.mark(&pri_ord, None, "health", "the proxy reads it alive again");
    proxy.set_health(&pri_ord, WorkerHealth::Alive);

    rig.refresh_witnesses();
    scenario_harness::callflow::hangup(&mut dialog, &bob).await;
    fh.advance(Duration::from_secs(1)).await;
    assert_eq!(rig.holds(), [0, 0, 0], "the primary releases the call at its end");
    assert!(backup.holds_any_trace(&call_ref).await, "the backup's replica reads the call live");
    let recreated = fh
        .pump_until(Duration::from_secs(10), RELEASED_WATCHED, async || {
            rig.refresh_witnesses();
            rig.holds() != [0, 0, 0]
        })
        .await;
    assert!(!recreated, "the released set is never re-created: {:?}", rig.holds());
    assert_eq!(rig.store.stats().reregistered_calls, 0, "no set re-registered");

    fh.heal(&pri_ord, backup_of(&pri_ord));
    let cleared = fh
        .pump_until(Duration::from_secs(10), Duration::from_secs(720), async || {
            rig.refresh_witnesses();
            backup.memory_clean() && !backup.holds_any_trace(&call_ref).await
        })
        .await;
    assert!(cleared, "the backup's replica leaves by its TTL");
    assert_eq!(rig.holds(), [0, 0, 0], "and the set stays released");
    assert_eq!(total_cdrs_for(&[&w_b1, &w_b2], &call_ref), 1, "the call's one CDR");
    fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    rig.release_witnesses();
    assert_call_fully_over(&[&w_b1, &w_b2], &call_ref, &rig.store).await;
    fh.tear_down().await;
    drop(proxy);
}

/// A primary heard from after its verdict: the lost shape, its process still
/// running, its endpoint not ready; the replication link heals long enough
/// for a frame from it to reach the backup, which clears the verdict, then
/// the node is lost for good. No later verdict is told, so at the replica's
/// TTL the backup evicts the quiet call's replica silently, no CDR, and the
/// caller's BYE meets no dialog (RFC 3261 §12.2.2).
#[tokio::test(start_paused = true)]
async fn a_primary_heard_after_its_verdict_is_not_reaped_as_lost() {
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
    } = establish("primary-heard-after-its-verdict").await;
    let (primary, backup) =
        if pri_ord == "b1" { (&mut w_b1, &mut w_b2) } else { (&mut w_b2, &mut w_b1) };
    let lost_at = silence_the_node(&mut fh, &proxy, primary, &pri_ord).await;
    flip_not_ready(&mut fh, &pri_ord, lost_at).await;
    read_dead_and_kept(backup, &pri_ord, &call_ref).await;
    let heal_at = lost_at + HEARD_AT.as_millis() as i64;
    fh.advance(Duration::from_millis((heal_at - fh.now_ms()) as u64)).await;
    fh.heal(&pri_ord, backup_of(&pri_ord));
    fh.advance(Duration::from_secs(3)).await;
    fh.partition(&pri_ord, backup_of(&pri_ord));
    fh.advance(CONFIRMED_WITHIN).await;
    primary.crash();
    let backup = &*backup;
    assert_eq!(backup.peer_link(&pri_ord), PeerLink::Kept, "the primary reads not ready");
    assert_eq!(backup.metrics().dead_verdicts_taken_total(), 1, "and no later verdict is told");

    let reaped = fh
        .settle_lossy_cleanup(async || {
            backup.memory_clean() && !backup.holds_any_trace(&call_ref).await
        })
        .await;
    assert!(reaped, "the backup's replica is evicted past its TTL");
    assert_eq!(total_cdrs_for(&[backup], &call_ref), 0, "silently: its primary was heard");
    assert_eq!(read_dead_reaps(backup), (0, 0), "nothing discharged for a read-dead primary");

    let mut bye = dialog.bye().await;
    bye.expect(481).await;
    fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    assert_call_fully_released(&[&w_b1, &w_b2], &call_ref).await;
    fh.tear_down().await;
    drop(proxy);
}

/// Answer each keepalive OPTIONS that reached `alice` or `bob`.
async fn answer_keepalives(alice: &Agent, bob: &Agent) {
    for party in [alice, bob] {
        if let Some(mut t) = party.try_receive_tolerating("OPTIONS", &[]).await {
            t.respond(200, "OK").await;
        }
    }
}

/// A lost primary replaced before its quiet call's replica reaches its TTL.
/// At t0 + [`REPLACED_AT`] the lost pod leaves the slice and a new one of its
/// ordinal starts at a new address: the backup lists it not ready, the proxy
/// reads it alive. The replacement reclaims the call from the backup, whose
/// new Backup puller from it reaches it with no frame through the reap: the
/// connect is held. The verdict acted on the lost incarnation's puller, so the
/// replacement does not read dead: the backup evicts the replica silently,
/// writes no CDR and deletes nothing, and the call lives on at the replacement
/// to the caller's BYE, with its one CDR.
#[tokio::test(start_paused = true)]
async fn a_lost_primary_replaced_before_the_ttl_keeps_its_reclaimed_call() {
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
    } = establish("lost-primary-replaced-before-the-ttl").await;
    let (primary, backup) =
        if pri_ord == "b1" { (&mut w_b1, &mut w_b2) } else { (&mut w_b2, &mut w_b1) };
    let lost_at = fh.now_ms();
    lose_the_node(&mut fh, &proxy, primary, &pri_ord).await;
    let backup = &*backup;
    read_dead_and_kept(backup, &pri_ord, &call_ref).await;

    let replaced_at = lost_at + REPLACED_AT.as_millis() as i64;
    fh.advance(Duration::from_millis((replaced_at - fh.now_ms()) as u64)).await;
    fh.depart(&pri_ord);
    fh.advance(Duration::from_secs(1)).await;
    assert_eq!(backup.peer_link(&pri_ord), PeerLink::Parked, "the lost pod left the slice");
    fh.heal(&pri_ord, backup_of(&pri_ord));
    fh.mark(&pri_ord, None, "reboot", "the replacement starts at a new address");
    let new_addr = primary.reboot().await;
    fh.note_worker_rebound(&pri_ord, new_addr);
    fh.black_hole(&pri_ord);
    fh.publish_to_itself(&pri_ord);
    backup.simulate_peer_starting(&pri_ord);
    proxy.add_worker(&pri_ord, new_addr);
    proxy.set_health(&pri_ord, WorkerHealth::Alive);
    let primary = &*primary;
    let reclaimed = fh
        .pump_until(Duration::from_millis(100), Duration::from_secs(30), async || {
            answer_keepalives(&alice, &bob).await;
            primary.serves(&call_ref)
        })
        .await;
    assert!(reclaimed, "the replacement reclaims the call");
    assert_eq!(backup.peer_link(&pri_ord), PeerLink::Kept, "the backup lists it not ready");

    let reaped = fh
        .pump_until(Duration::from_secs(2), Duration::from_secs(180), async || {
            answer_keepalives(&alice, &bob).await;
            backup.memory_clean() && !backup.holds_any_trace(&call_ref).await
        })
        .await;
    assert!(reaped, "the backup's replica is evicted past its TTL");
    assert_eq!(total_cdrs_for(&[backup], &call_ref), 0, "silently: no CDR from the backup");
    assert_eq!(read_dead_reaps(backup), (0, 0), "nothing discharged for a read-dead primary");
    assert!(primary.serves(&call_ref), "the replacement still serves the call");

    fh.heal(&pri_ord, backup_of(&pri_ord));
    fh.advance(Duration::from_secs(3)).await;
    let nodes = [primary, backup];
    let (drained, cdrs) =
        hang_up_and_settle(&fh, &alice, &bob, &mut dialog, &nodes, &call_ref).await;
    assert!(drained, "the replacement ends the call");
    assert_eq!(cdrs, 1, "with the call's one CDR");
    assert_call_fully_released(&nodes, &call_ref).await;
    fh.tear_down().await;
    drop(proxy);
}
