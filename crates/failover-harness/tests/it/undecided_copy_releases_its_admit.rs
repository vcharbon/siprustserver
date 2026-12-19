//! **A new call's primary dies after its limiter admit landed, before the write
//! that records the admit reached the backup.** The backup holds the call as it
//! was born: undecided, its limiter state uncounted, while the limiter counts
//! the set the dead primary's admit asked for under the call's key.
//!
//! ```text
//!   alice ─INVITE─▶ proxy ─▶ primary: the call born, backed up; decision asked
//!   alice ◀──100── proxy ◀── primary
//!                            decision answers: the admit of [x, y] lands
//!                            the turn's write is held from the backup
//!                            ✗ primary killed ✗
//!   past the start bound the backup takes the call over, or the rebooted
//!   primary reclaims it: bare 503 to alice, nothing asked, no one dialled;
//!   x and y are back to 0 at the end
//! ```
//!
//! The copy may have been admitted, so it releases the call's key when it ends,
//! not the lease (here an hour long, so only a release frees the set). The
//! release is keyed by the call: a second one, the departure's discharge of the
//! ended copy, frees nothing more.
//!
//! Timing axes: the primary dies with its decision turn held where its write
//! is logged, nothing of it sent; the copy ends past the start bound, by the
//! announced departure, by the confirmed dead verdict, or by the reclaim of the
//! primary rebooted with no verdict told.
//!
//! Beyond the failover sweep: the limiter release of an undecided copy.

use std::sync::atomic::Ordering;
use std::time::Duration;

use failover_harness::{
    assert_call_fully_over, total_cdrs_for, FailoverHarness, ProxySut, ReplicatedB2buaSut, TurnAt,
    TurnPoint, WorkerHealth,
};
use scenario_harness::{Agent, ClientInvite};

use crate::departure_support::{call_id_placed_on, CountedDecision};
use crate::inflight_resend::KILL_SETTLE;
use crate::limiter_release_by_call::{
    limited_decision, replicated_call_ref, spawn_workers, LimiterRig,
};
use crate::undecided_call_settled_on_departure::rejections_to;

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";

/// The call's primary, the worker its Call-ID is placed on, and its backup.
const PRIMARY: &str = "b1";
const BACKUP: &str = "b2";

/// How long the routing decision takes to answer.
const DECISION_DELAY: Duration = Duration::from_secs(1);
/// When the backup learns the primary is gone, after the INVITE's receipt:
/// past the start bound, so its copy asks nothing and refuses the caller.
const ENDS_AT: Duration = Duration::from_millis(4_200);
const _: () =
    assert!(ENDS_AT.as_millis() as i64 > b2bua::config::B2buaConfig::DEFAULT_CALL_START_BOUND_MS);
/// Longer than the replication idle bound: a dead verdict on a silent primary
/// is confirmed within it.
const CONFIRMED_WITHIN: Duration = Duration::from_secs(3);

/// The cluster once the primary died with the call's admit counted and the
/// backup holding the call as born.
struct Killed {
    fh: FailoverHarness,
    alice: Agent,
    bob: Agent,
    rig: LimiterRig,
    proxy: ProxySut,
    primary: ReplicatedB2buaSut,
    backup: ReplicatedB2buaSut,
    call_ref: String,
    call: ClientInvite,
    received: i64,
}

/// Place a call on [`PRIMARY`] whose decision holds `[x, y]`, hold the
/// primary's writes from the backup once the backup holds the born call, and
/// kill the primary at its decision turn's logged sub-point: the admit landed,
/// nothing of the turn left, its write never reaches the backup.
async fn admitted_then_killed(name: &str) -> Killed {
    let mut fh = FailoverHarness::new(name, &[PRIMARY, BACKUP]);
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let rig = LimiterRig::serve(&fh).await;
    let (decision, consults) =
        CountedDecision::counting(limited_decision(&["x", "y"]), DECISION_DELAY);
    let (proxy, w_b1, w_b2) = spawn_workers(&mut fh, &rig, decision).await;
    let reached = fh.turn_points().arm(TurnAt { turn: 1, point: TurnPoint::Logged });

    let received = fh.now_ms();
    let mut call = alice
        .invite(&bob)
        .with_sdp(OFFER)
        .with_call_id(call_id_placed_on(PRIMARY, name))
        .through(proxy.addr())
        .send()
        .await;
    call.expect(100).await;
    let call_ref = replicated_call_ref(&fh, &w_b2, PRIMARY).await;
    fh.hold_writes(PRIMARY, BACKUP);

    let held = tokio::time::timeout(Duration::from_secs(10), reached)
        .await
        .expect("the decision's turn is reached")
        .expect("the armed turn is handed over");
    assert_eq!(held.node, PRIMARY, "the turn is held at the primary");
    assert_eq!(consults.load(Ordering::SeqCst), 1, "the primary asked the decision");
    assert_eq!(rig.holds(), [1, 1, 0], "the primary's admit counts the call");

    let (mut primary, backup) = (w_b1, w_b2);
    fh.mark(PRIMARY, None, "crash", "its admit landed, its turn's write held from the backup");
    primary.crash();
    drop(held);
    Killed { fh, alice, bob, rig, proxy, primary, backup, call_ref, call, received }
}

/// Advance the paused clock to `at` after `origin`, epoch ms on `fh`'s clock.
async fn advance_to(fh: &FailoverHarness, origin: i64, at: Duration) {
    let left = origin + at.as_millis() as i64 - fh.now_ms();
    assert!(left > 0, "{at:?} after the INVITE is still ahead: {left} ms");
    fh.advance(Duration::from_millis(left.unsigned_abs())).await;
}

/// The departure is announced past the start bound: the backup takes the call
/// over, refuses the caller the bare 503 and asks nothing. Its end releases the
/// key at once: the admitted set is freed, no lease lapsed.
#[tokio::test(start_paused = true)]
async fn an_undecided_copy_ended_on_the_departure_releases_the_admit_its_primary_sent() {
    let name = "undecided-copy-release-on-departure";
    let Killed { mut fh, alice, bob, rig, proxy, primary, backup, call_ref, mut call, received } =
        admitted_then_killed(name).await;
    advance_to(&fh, received, ENDS_AT).await;
    fh.mark(PRIMARY, None, "departure", "the proxy reads it dead, its endpoint leaves");
    proxy.set_health(PRIMARY, WorkerHealth::Dead);
    backup.simulate_peer_removed(PRIMARY);
    fh.advance(KILL_SETTLE).await;

    call.expect(503).await;
    assert_eq!(rejections_to(&fh, &alice), 1, "one final");
    assert_eq!(rig.holds(), [0, 0, 0], "the copy's end released the admitted set");
    let stats = rig.store.stats();
    assert_eq!(stats.releases_total, 1, "by one release");
    assert_eq!(stats.lease_expired_calls, 0, "not by the lease");

    let over = fh
        .settle_terminal(async || backup.memory_clean() && !backup.holds_any_trace(&call_ref).await)
        .await;
    assert!(over, "nothing of the call is left live or stored");
    assert_eq!(total_cdrs_for(&[&backup], &call_ref), 1, "the backup writes the one CDR");
    fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    assert!(!fh.sip_entries().iter().any(|e| e.to == bob.addr()), "the callee is never dialled");
    rig.release_witnesses();
    assert_call_fully_over(&[&backup], &call_ref, &rig.store).await;
    fh.assert_sip_rfc_clean(name);
    fh.tear_down().await;
    drop((primary, proxy));
}

/// The proxy reads the primary dead past the start bound and the silent stream
/// confirms it: the backup takes the call over, refuses the caller the bare
/// 503, defers the CDR to the primary and releases the key at once. The
/// primary's departure then discharges the ended copy: the one CDR, and a
/// second release of the key.
#[tokio::test(start_paused = true)]
async fn an_undecided_copy_ended_on_the_dead_verdict_releases_once_and_the_departure_frees_nothing()
{
    let name = "undecided-copy-release-on-the-verdict";
    let Killed { mut fh, alice, bob, rig, proxy, primary, backup, call_ref, mut call, received } =
        admitted_then_killed(name).await;
    advance_to(&fh, received, ENDS_AT).await;
    fh.mark(PRIMARY, None, "verdict", "the proxy reads it dead, its endpoint stays");
    proxy.set_health(PRIMARY, WorkerHealth::Dead);
    fh.advance(CONFIRMED_WITHIN).await;
    assert_eq!(backup.metrics().dead_verdicts_unconfirmed_total(), 0, "the silent stream confirms");

    call.expect(503).await;
    assert_eq!(rig.holds(), [0, 0, 0], "the copy's end released the admitted set");
    assert_eq!(rig.store.stats().lease_expired_calls, 0, "not the lease");
    assert_eq!(total_cdrs_for(&[&backup], &call_ref), 0, "the CDR waits for the primary");
    let released_at_the_end = rig.store.stats().releases_total;
    assert_eq!(released_at_the_end, 1, "one release");

    fh.mark(PRIMARY, None, "departure", "the dead primary's endpoint leaves");
    fh.depart(PRIMARY);
    let discharged = fh
        .settle_terminal(async || {
            total_cdrs_for(&[&backup], &call_ref) == 1
                && backup.memory_clean()
                && !backup.holds_any_trace(&call_ref).await
        })
        .await;
    assert!(discharged, "the departure's sweep discharged the ended copy");
    fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    assert_eq!(
        rig.store.stats().releases_total,
        released_at_the_end + 1,
        "the discharge releases the key again"
    );
    assert_eq!(rig.store.stats().lease_expired_calls, 0, "no lease lapsed");
    assert!(!fh.sip_entries().iter().any(|e| e.to == bob.addr()), "the callee is never dialled");
    rig.release_witnesses();
    assert_call_fully_over(&[&backup], &call_ref, &rig.store).await;
    fh.assert_sip_rfc_clean(name);
    fh.tear_down().await;
    drop((primary, proxy));
}

/// The proxy reads the primary dead and tells no verdict, so the backup takes
/// nothing over. Past the start bound the primary reboots empty, at a new
/// address, and its reclaim restores the call as born from the backup: the
/// reclaimed copy refuses the caller the bare 503, asks nothing, and releases
/// the key at once. Its resumed writes end the backup's copy.
#[tokio::test(start_paused = true)]
async fn an_undecided_call_reclaimed_by_its_rebooted_primary_releases_the_admit_sent_before_the_crash(
) {
    let name = "undecided-copy-release-on-the-reclaim";
    let Killed {
        mut fh,
        alice,
        bob,
        rig,
        mut proxy,
        mut primary,
        backup,
        call_ref,
        mut call,
        received,
    } = admitted_then_killed(name).await;
    proxy.tell_no_dead_verdict();
    fh.mark(PRIMARY, None, "read dead", "the proxy tells no verdict, its endpoint stays");
    proxy.set_health(PRIMARY, WorkerHealth::Dead);
    advance_to(&fh, received, ENDS_AT).await;

    fh.mark(PRIMARY, None, "reboot", "restart empty, higher gen, new pod IP");
    let new_addr = primary.reboot().await;
    proxy.set_address(PRIMARY, new_addr);
    fh.note_worker_rebound(PRIMARY, new_addr);
    for _ in 0..20 {
        fh.advance(Duration::from_millis(500)).await;
        if primary.is_ready() {
            break;
        }
    }
    assert!(primary.is_ready(), "the rebooted primary re-hydrated from the backup");
    proxy.set_health(PRIMARY, WorkerHealth::Alive);
    fh.resume(PRIMARY, BACKUP);

    call.expect(503).await;
    assert_eq!(rig.holds(), [0, 0, 0], "the reclaimed copy's end released the admitted set");
    let stats = rig.store.stats();
    assert_eq!(stats.releases_total, 1, "by one release");
    assert_eq!(stats.lease_expired_calls, 0, "not by the lease");

    let over = fh
        .settle_terminal(async || {
            total_cdrs_for(&[&primary], &call_ref) == 1
                && primary.memory_clean()
                && backup.memory_clean()
                && !primary.holds_any_trace(&call_ref).await
                && !backup.holds_any_trace(&call_ref).await
        })
        .await;
    assert!(over, "nothing of the call is left live or stored on either node");
    assert_eq!(total_cdrs_for(&[&backup], &call_ref), 0, "the primary writes the one CDR");
    fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    assert_eq!(rig.store.stats().releases_total, 1, "no release after the end");
    assert!(!fh.sip_entries().iter().any(|e| e.to == bob.addr()), "the callee is never dialled");
    rig.release_witnesses();
    assert_call_fully_over(&[&primary, &backup], &call_ref, &rig.store).await;
    fh.assert_sip_rfc_clean(name);
    fh.tear_down().await;
    drop(proxy);
}
