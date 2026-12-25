//! **A parked call whose callee its backup dialled is served, however late it
//! is armed.** The turn that routes the call is applied at the backup and the
//! primary dies before a message of that turn left. The backup takes the call
//! over and dials the callee. The primary returns, takes the call back and
//! parks it: nothing it holds tells that the callee was dialled, and the
//! caller, who has heard nothing, repeats her INVITE (RFC 3261 §17.1.1.2). The
//! callee's answer is the caller's all the same: refusing her would leave him
//! ringing for no one, his 200 unacknowledged.
//!
//! ```text
//!   alice ──INVITE──▶ P writes the call · S applies it · P dies
//!   S takes the call over ──INVITE──▶ bob · P restarts, holds the call parked
//!   alice ──INVITE copy──▶ P: nothing answers it
//!   the call is armed · bob ──180, 200──▶ P ──180, 200──▶ alice
//! ```
//!
//! The timing axes: each replication frame takes 20 ms each way; the kill
//! lands at the instant the backup applied the write, its report not yet sent;
//! the proxy reads the primary dead at once, and alive again once it is back;
//! the primary's endpoint reads not ready when the copy arrives and past the
//! start bound (ADR-0070), 4 s from the INVITE's receipt. The endpoint reading
//! ready arms the call before the callee rings, or his 180 arms it, the
//! endpoint still not ready.
//!
//! Beyond the failover sweep: a primary that returns behind its backup's dial
//! and whose calls stay parked while its endpoint reads not ready.

use std::time::Duration;

use failover_harness::{TurnAt, TurnPoint, WorkerHealth};
use scenario_harness::{ClientInvite, ServerTxn};

use crate::away_backup_support::{caller_hangs_up, ANSWER};
use crate::restart_ahead_support::{Scene, BACKUP, PRIMARY};

/// The delay of each replication stream between the two workers, each way.
const ONE_WAY_MS: u64 = 20;
/// The restarted primary's whole bootstrap over that link, with room.
const RESTORED_WITHIN: Duration = Duration::from_secs(5);
/// How long the call stays parked: past the start bound, 4 s.
const PARKED_FOR: Duration = Duration::from_millis(4_300);
/// Between two messages of the callee.
const A_WHILE: Duration = Duration::from_millis(500);

/// The backup dialled the callee, and the returned primary has held the call
/// parked past the start bound, the caller's copy unanswered.
async fn dialled_by_the_backup_then_parked(name: &str) -> (Scene, ClientInvite, ServerTxn, String) {
    let mut s = Scene::start(name).await;
    s.fh.delay(PRIMARY, BACKUP, ONE_WAY_MS);
    s.fh.delay(BACKUP, PRIMARY, ONE_WAY_MS);
    let applied = s.fh.turn_points().arm(TurnAt { turn: 1, point: TurnPoint::Applied });
    let call = s.invite().await;
    let held = applied.await.expect("the backup applies the INVITE's turn");
    let call_ref = held.call_ref.clone();
    s.fh.flap_not_ready(PRIMARY);
    s.fh.mark(PRIMARY, None, "crash", "the process dies");
    s.primary.crash();
    held.release();
    s.proxy.set_health(PRIMARY, WorkerHealth::Dead);
    let uas = s.bob.receive("INVITE").await;

    s.fh.mark(PRIMARY, None, "reboot", "it restarts empty at the same address");
    s.primary.restart_in_place().await;
    s.primary_ready_within(RESTORED_WITHIN).await;
    s.proxy.set_health(PRIMARY, WorkerHealth::Alive);
    call.retransmit().await;
    s.fh.advance(PARKED_FOR).await;
    assert!(s.primary.parks(&call_ref), "the restarted primary holds the call parked");
    assert!(!s.backup.serves(&call_ref), "its backup's copy stood down");
    let heard = s.reached(s.alice.addr(), 0);
    assert!(heard.is_empty(), "the caller has heard nothing: {heard:?}");
    (s, call, uas, call_ref)
}

/// The callee rings and answers, the caller hears both, and hangs up.
async fn rings_answers_and_ends(
    name: &str,
    (s, mut call, mut uas, call_ref): (Scene, ClientInvite, ServerTxn, String),
) {
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    s.fh.advance(A_WHILE).await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    s.bob.receive("ACK").await;
    s.fh.advance(A_WHILE).await;
    let branches = s.dialled();
    assert_eq!(branches.len(), 1, "the callee is dialled once: {branches:?}");
    caller_hangs_up(&mut dialog, &s.bob).await;
    s.ends_taken_over_once(name, &call_ref).await;
}

/// The callee has answered nothing yet when the call is armed, so the armed
/// call repeats his INVITE to him (RFC 3261 §17.1.1.2), on the branch the
/// backup's dial used.
#[tokio::test(start_paused = true)]
async fn a_call_dialled_by_its_backup_and_armed_late_by_its_endpoint_is_served() {
    let name = "backup-dialled-call-armed-late-by-its-endpoint";
    let mut parked = dialled_by_the_backup_then_parked(name).await;
    parked.0.fh.flap_ready(PRIMARY);
    parked.0.bob.receive("INVITE").await;
    parked.0.fh.advance(A_WHILE).await;
    rings_answers_and_ends(name, parked).await;
}

#[tokio::test(start_paused = true)]
async fn a_call_dialled_by_its_backup_and_armed_late_by_the_callees_ringing_is_served() {
    let name = "backup-dialled-call-armed-late-by-its-180";
    let parked = dialled_by_the_backup_then_parked(name).await;
    rings_answers_and_ends(name, parked).await;
}
