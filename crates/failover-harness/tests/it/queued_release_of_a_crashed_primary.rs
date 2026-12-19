//! **A release a primary queued for a call it removed, then lost with its crash,
//! leaves from the call's backup once the primary reads dead or departed
//! there, or its next process speaks.** The primary ends the call, writes the
//! CDR and removes the call, its removal replicated, and queues the release of
//! the call's limiter key; the queue is not replicated, so a crash before the
//! release leaves loses it. The backup holds no copy of the call but buries its
//! removal under the call's incarnation, which is the limiter key: it releases
//! the key once a confirmed dead verdict, the departure, or the first frame of
//! the primary's next generation tells it the process that queued the release
//! is gone. The release is keyed by the call, so it frees the call's set once
//! and nothing of a neighbour's: each id carries a witness hold that a surplus
//! release would take.
//!
//! ```text
//!   the limiter stalls · alice ──BYE──▶ P   (CDR, removal replicated, release queued)
//!   P crashes with its queue · the proxy reads it dead, it departs,
//!     or it restarts in place with no verdict
//!   B releases the buried call's key: the set is freed then, not at the lease
//! ```
//!
//! Beyond the failover sweep: the limiter count of a call removed just before
//! its primary's crash.

use std::time::Duration;

use call_limiter::LimiterConfig;
use failover_harness::{assert_call_fully_over, cookie_field, ReplicatedB2buaSut, WorkerHealth};

use crate::limiter_release_by_call::{
    limited_decision, replicated_call_ref, spawn_workers, LimiterRig,
};

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";
const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";

/// The limiter's lease: short, so the scenario runs past it and reads whether
/// the call's set lapsed.
const LEASE_SEC: i64 = 60;

/// Longer than the replication idle bound (`B2BUA_REPL_IDLE_TIMEOUT_MS`): a
/// dead verdict on a primary whose stream fell silent is confirmed within it.
const CONFIRMED_WITHIN: Duration = Duration::from_secs(3);

/// Past the Backup puller's backoff ceiling (2 s) and one connect bound (2 s):
/// the backup's stream reaches a primary restarted in place within it.
const RECONNECTED_WITHIN: Duration = Duration::from_secs(5);

/// How the backup learns the crashed primary is gone.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Gone {
    /// The proxy reads it dead; the backup's stream confirms the verdict.
    ReadDead,
    /// Its endpoint leaves the slice.
    Departed,
    /// It restarts in place at the same address, with no verdict and no
    /// departure: the backup's stream reaches its next generation.
    RestartedInPlace,
}

impl Gone {
    /// How long after the crash the backup has learnt the primary is gone.
    fn learnt_within(self) -> Duration {
        match self {
            Gone::ReadDead | Gone::Departed => CONFIRMED_WITHIN,
            Gone::RestartedInPlace => RECONNECTED_WITHIN,
        }
    }
}

/// The primary crashes while the release of a call it ended waits in its
/// release queue, read dead by the proxy.
#[tokio::test(start_paused = true)]
async fn a_release_queued_on_a_crashed_primary_leaves_from_the_backup_at_the_dead_verdict() {
    the_backup_sends_the_lost_release(Gone::ReadDead).await;
}

/// The primary crashes while the release of a call it ended waits in its
/// release queue, then departs.
#[tokio::test(start_paused = true)]
async fn a_release_queued_on_a_crashed_primary_leaves_from_the_backup_at_its_departure() {
    the_backup_sends_the_lost_release(Gone::Departed).await;
}

/// The primary crashes while the release of a call it ended waits in its
/// release queue, then restarts in place before any proxy reads it dead.
#[tokio::test(start_paused = true)]
async fn a_release_queued_on_a_crashed_primary_leaves_from_the_backup_when_it_restarts_in_place() {
    the_backup_sends_the_lost_release(Gone::RestartedInPlace).await;
}

/// The call holds `[x, y]` under a short lease; the limiter stalls, the caller
/// hangs up on the primary, which writes the CDR, removes the call and
/// replicates the removal, its release queued. The primary crashes with the
/// queue, the limiter resumes, and the backup reads the primary `gone`: the
/// call's set is freed within the verdict's confirmation, or the reconnect to
/// the restarted process, by one release. Past the lease no set lapsed and
/// nothing was released again.
///
/// Timing axes: the delete is applied on the backup before the crash (read
/// there), the release still queued (the limiter stalled); the limiter answers
/// again at the crash; the verdict, the departure or the restart comes after
/// the crash, with no copy of the call anywhere to take over. The restart
/// comes with no verdict taken on the backup.
async fn the_backup_sends_the_lost_release(gone: Gone) {
    let mut fh = failover_harness::FailoverHarness::new(
        "queued-release-of-a-crashed-primary",
        &["b1", "b2"],
    );
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let rig = LimiterRig::serve_with(&fh, LimiterConfig { lease_sec: LEASE_SEC }).await;
    let (proxy, mut w_b1, mut w_b2) =
        spawn_workers(&mut fh, &rig, limited_decision(&["x", "y"])).await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
    let mut uas = bob.receive("INVITE").await;
    let primary_ord = cookie_field(uas.request(), "w_pri").unwrap_or_default();
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    fh.advance(Duration::from_millis(500)).await;
    assert_eq!(rig.holds(), [1, 1, 0], "the established call holds x and y");
    let backup_sut = if primary_ord == "b1" { &w_b2 } else { &w_b1 };
    let call_ref = replicated_call_ref(&fh, backup_sut, &primary_ord).await;

    rig.stall();
    scenario_harness::callflow::hangup(&mut dialog, &bob).await;
    fh.advance(Duration::from_millis(500)).await;
    let (primary, backup): (&mut ReplicatedB2buaSut, &mut ReplicatedB2buaSut) =
        if primary_ord == "b1" { (&mut w_b1, &mut w_b2) } else { (&mut w_b2, &mut w_b1) };
    assert!(!primary.serves(&call_ref), "the primary removed the call");
    assert!(!backup.holds_any_trace(&call_ref).await, "the removal reached the backup");
    assert_eq!(primary.metrics().limiter().release_queue_depth(), 1, "its release waits");
    assert_eq!(primary.cdr_records().len(), 1, "the primary wrote the CDR");
    assert_eq!(rig.holds(), [1, 1, 0], "the stalled limiter applied nothing");

    primary.crash();
    rig.resume();
    match gone {
        Gone::ReadDead => proxy.set_health(&primary_ord, WorkerHealth::Dead),
        Gone::Departed => fh.depart(&primary_ord),
        Gone::RestartedInPlace => {
            primary.restart_in_place().await;
        }
    }
    fh.advance(gone.learnt_within()).await;
    if gone == Gone::RestartedInPlace {
        assert_eq!(backup.metrics().dead_verdicts_taken_total(), 0, "no verdict on the primary");
    }
    assert_eq!(
        rig.holds(),
        [0, 0, 0],
        "the backup released the call's key: the witnesses are intact"
    );
    assert_eq!(rig.store.stats().releases_total, 1, "one release, the backup's");

    for _ in 0..LEASE_SEC + 5 {
        fh.advance(Duration::from_secs(1)).await;
        rig.refresh_witnesses();
    }
    assert_eq!(rig.store.stats().lease_expired_calls, 0, "released, not lapsed");
    assert_eq!(rig.store.stats().releases_total, 1, "released once");
    assert_eq!(rig.holds(), [0, 0, 0], "the witnesses are intact");
    rig.release_witnesses();
    assert_call_fully_over(&[&w_b1, &w_b2], &call_ref, &rig.store).await;
    fh.tear_down().await;
}
