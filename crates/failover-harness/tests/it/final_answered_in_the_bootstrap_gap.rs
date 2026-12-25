//! **A callee's final that meets its replaced primary before the call is
//! restored there reaches the restored call.** The primary dies while the
//! callee rings and its replacement, at a new address, hears SIP before its
//! bootstrap brought the call back. The callee answers in that gap. The
//! primary, not ready, leaves the final alone: an ACK of it, or a BYE of its
//! dialog, would end the callee's part of a call this node is about to serve.
//! The callee repeats the final (RFC 3261 §13.3.1.4 a 2xx, §17.2.1 a non-2xx)
//! and the restored call takes the copy.
//!
//! The same gap meets the caller's CANCEL. It names her INVITE (§9.1), whose
//! Request-URI states no `callRef` of ours, and a 481 would leave the callee
//! ringing for a caller who gave up.
//!
//! ```text
//!   alice ──INVITE──▶ P ──INVITE──▶ bob ──180──▶ … S holds the ringing call
//!   P dies, a new P is published at once, its bootstrap slowed
//!   bob ──final──▶ P, which does not hold the call: nothing answers it
//!   P restores the call · bob's copy reaches it · alice has her final
//! ```
//!
//! The timing axes: the ringing turn is applied at the backup long before the
//! kill, nothing of the call is in flight then; the backup takes nothing over,
//! no verdict on the primary being taken; the primary's own endpoint reads
//! ready throughout, so a restored call is armed at once; the first copy of
//! the final reaches the primary before any frame of its bootstrap does.
//!
//! Beyond the failover sweep: a primary replaced ahead of any dead verdict,
//! met by a response before its bootstrap delivered.

use std::time::Duration;

use failover_harness::ReplicatedB2buaSut;
use sip_message::Method;

use crate::away_backup_support::{caller_hangs_up, ANSWER};
use crate::inflight_resend::last_request_sent;
use crate::restart_ahead_support::{Scene, BACKUP, PRIMARY};

/// How late each frame of the backup reaches the replaced primary: the
/// callee's first final, one hop away, meets the primary before any of them.
const BOOTSTRAP_DELAY_MS: u64 = 1_000;
/// The pullers' bootstrap hard timer (`PullerConfig::default`).
const HARD_TIMER: Duration = Duration::from_secs(10);
/// Past the hop from the callee to the primary and back, far inside the
/// bootstrap's delay and T1, the final's first repeat.
const IN_THE_GAP: Duration = Duration::from_millis(200);

fn holds_nothing_yet(primary: &ReplicatedB2buaSut, call_ref: &str) {
    assert!(!primary.is_ready(), "the replaced primary is not ready");
    assert!(!primary.serves(call_ref), "nor does it hold the call");
}

#[tokio::test(start_paused = true)]
async fn an_answer_meeting_the_primary_before_its_bootstrap_reaches_the_restored_call() {
    let name = "answer-in-the-bootstrap-gap";
    let mut s = Scene::start(name).await;
    let (mut call, mut uas, call_ref) = s.ringing().await;
    s.fh.delay(BACKUP, PRIMARY, BOOTSTRAP_DELAY_MS);
    s.replace_the_primary().await;

    let since = s.recorded();
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    s.fh.advance(IN_THE_GAP).await;
    holds_nothing_yet(&s.primary, &call_ref);
    let drawn = s.reached(s.bob.addr(), since);
    assert!(drawn.is_empty(), "the callee's answer is left for the restored call: {drawn:?}");

    s.primary_ready_within(HARD_TIMER).await;
    s.fh.advance(IN_THE_GAP).await;
    assert!(s.bob.repeat_unacked_finals().await, "the callee's 200 awaits its ACK");
    call.expect(200).await;
    let mut dialog = call.ack().await;
    s.bob.receive("ACK").await;
    s.fh.advance(IN_THE_GAP).await;
    let to_bob = s.reached(s.bob.addr(), since);
    assert_eq!(to_bob.len(), 1, "one ACK and no BYE reach the callee: {to_bob:?}");

    caller_hangs_up(&mut dialog, &s.bob).await;
    s.ends(name, &call_ref).await;
}

#[tokio::test(start_paused = true)]
async fn a_rejection_meeting_the_primary_before_its_bootstrap_reaches_the_restored_call() {
    let name = "rejection-in-the-bootstrap-gap";
    let mut s = Scene::start(name).await;
    let (mut call, mut uas, call_ref) = s.ringing().await;
    s.fh.delay(BACKUP, PRIMARY, BOOTSTRAP_DELAY_MS);
    s.replace_the_primary().await;

    let since = s.recorded();
    uas.respond(486, "Busy Here").await;
    s.fh.advance(IN_THE_GAP).await;
    holds_nothing_yet(&s.primary, &call_ref);
    let drawn = s.reached(s.bob.addr(), since);
    assert!(drawn.is_empty(), "the callee's 486 is left for the restored call: {drawn:?}");

    s.primary_ready_within(HARD_TIMER).await;
    s.fh.advance(IN_THE_GAP).await;
    assert!(s.bob.repeat_unacked_finals().await, "the callee's 486 awaits its ACK");
    call.expect(486).await;
    s.fh.advance(IN_THE_GAP).await;
    let to_bob = s.reached(s.bob.addr(), since);
    assert_eq!(to_bob.len(), 1, "one ACK reaches the callee: {to_bob:?}");
    s.ends(name, &call_ref).await;
}

#[tokio::test(start_paused = true)]
async fn a_cancel_meeting_the_primary_before_its_bootstrap_ends_the_restored_call() {
    let name = "cancel-in-the-bootstrap-gap";
    let mut s = Scene::start(name).await;
    let (mut call, mut uas, call_ref) = s.ringing().await;
    s.fh.delay(BACKUP, PRIMARY, BOOTSTRAP_DELAY_MS);
    s.replace_the_primary().await;

    let since = s.recorded();
    let mut cancel = call.cancel().await;
    s.fh.advance(IN_THE_GAP).await;
    holds_nothing_yet(&s.primary, &call_ref);
    let drawn = s.reached(s.alice.addr(), since);
    assert!(drawn.is_empty(), "the caller's CANCEL is left for the restored call: {drawn:?}");

    s.primary_ready_within(HARD_TIMER).await;
    let (copy, to) = last_request_sent(&s.fh, s.alice.addr(), &Method::Cancel);
    s.alice.try_send_datagram(&copy, to).await.expect("the caller repeats her CANCEL");
    cancel.expect(200).await;
    call.expect(487).await;
    s.bob.receive("CANCEL").await.respond(200, "OK").await;
    uas.respond(487, "Request Terminated").await;
    s.bob.receive("ACK").await;
    s.fh.advance(IN_THE_GAP).await;
    let to_bob = s.reached(s.bob.addr(), since);
    let cancels = to_bob.iter().filter(|line| line.starts_with("CANCEL")).count();
    assert_eq!(cancels, 1, "one CANCEL reaches the callee: {to_bob:?}");
    s.ends(name, &call_ref).await;
}
