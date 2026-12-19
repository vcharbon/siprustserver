//! **A dial queued on the outbox at the freeze, the call cancelled meanwhile.**
//! The primary's routing decision answers and the primary writes the dial;
//! the write reaches the backup, but the backup's acknowledgement is held, so
//! the INVITE toward the callee waits on the primary's outbox for the write to
//! be applied. The primary freezes with it queued. The proxy reads it dead;
//! the caller CANCELs, and the CANCEL reaches the backup, which confirms on
//! the silent stream and takes the call over: it sends the INVITE its copy
//! records, answers the CANCEL 200 and the INVITE 487, and CANCELs the callee
//! once she rings. The primary thaws: the backup's writes reach it before the
//! queued INVITE could leave, and that INVITE, superseded, never leaves.
//!
//! ```text
//!   alice ─INVITE─▶ proxy ─▶ b1, 100 back; b2's acknowledgements held
//!   F−20 ms   b1's decision answers; it writes the dial; the INVITE to bob
//!             waits on the outbox
//!   F         b1 frozen: router, running time, both stream directions
//!   F+3 s     the proxy reads b1 dead
//!   F+3.5 s   alice's CANCEL ─▶ proxy ─▶ b2, held until b2 confirms on the
//!             silent stream; taken over: INVITE ─▶ bob, 200 and 487 ─▶ alice;
//!             bob's 180, CANCEL ─▶ bob, his 200 and 487, ACK
//!   F+8 s     b1 thaws; the streams come back with the thaw, or 1 s later
//!             (the axis); b2's writes reach b1
//!   bob holds one INVITE; the call settles to one CDR
//! ```
//!
//! Timing axes, from the freeze F: the dial's write at F−20 ms, the backup's
//! acknowledgement held from before the decision to the heal; the freeze lasts
//! 8 s, past the backup's confirmation; the heal comes with the thaw or 1 s
//! after it, inside the catch-up bound. The queued INVITE and the backup's
//! writes meet at the thaw in either order: the verdict does not depend on
//! in-order draining.
//!
//! Beyond the failover sweep: no sweep fault freezes a worker alone.

use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::ScriptedDecisionEngine;
use b2bua_harness::Pace;
use failover_harness::{FailoverHarness, ProxySut, ReplicatedB2buaSut, WorkerHealth};
use scenario_harness::Agent;

use crate::departure_support::{bring_up_deciding, call_id_placed_on, CountedDecision};
use crate::inflight_resend::settle_to_one_cdr;
use crate::thaw_after_a_takeover::{advance_to, requests_to, OFFER};

const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";
const PRIMARY: &str = "b1";
const BACKUP: &str = "b2";
/// How long the routing decision takes to answer: the caller holds her 100
/// before the primary dials.
const DECISION_DELAY: Duration = Duration::from_millis(500);
/// From the decision's answer to the freeze: the dial's write reached the
/// backup, its acknowledgement did not reach the primary, and the write cap
/// (100 ms) has not run out, so the INVITE toward the callee is still queued.
const QUEUED_FOR: Duration = Duration::from_millis(20);
/// When the proxy reads the frozen primary dead, after the freeze.
const READ_DEAD_AT: Duration = Duration::from_millis(3_000);
/// When the caller CANCELs, after the freeze.
const CANCELS_AT: Duration = Duration::from_millis(3_500);
/// When the primary thaws, after the freeze.
const THAWS_AT: Duration = Duration::from_millis(8_000);
/// How long after the thaw a late heal comes: inside the catch-up bound
/// (`B2BUA_THAW_CATCHUP_MS`, 2 s).
const LATE_HEAL: Duration = Duration::from_millis(1_000);
/// How long the cells run on after the heal: past the retransmissions of the
/// queued INVITE, had it left.
const AFTER_HEAL: Duration = Duration::from_millis(3_000);

/// The cluster once the backup ended the call over the frozen primary.
struct Cancelled {
    fh: FailoverHarness,
    alice: Agent,
    bob: Agent,
    proxy: ProxySut,
    w_b1: ReplicatedB2buaSut,
    w_b2: ReplicatedB2buaSut,
    call_ref: String,
    frozen: i64,
}

/// The primary frozen with its dial queued; the backup takes the caller's
/// CANCEL over and ends the call with the callee. Returns at [`THAWS_AT`],
/// the primary still frozen.
async fn cancelled_while_frozen(name: &str) -> Cancelled {
    let mut fh = FailoverHarness::new(name, &[PRIMARY, BACKUP]);
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let route = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.1", 5070));
    let (decision, _consults) = CountedDecision::counting(route, DECISION_DELAY);
    let (proxy, w_b1, w_b2) = bring_up_deciding(&mut fh, decision).await;
    let pace = fh.turn_points().router_pace().clone();
    let awake = w_b1.awake().expect("the primary replicates");

    let sent = fh.now_ms();
    let mut call = alice
        .invite(&bob)
        .with_sdp(OFFER)
        .with_call_id(call_id_placed_on(PRIMARY, name))
        .through(proxy.addr())
        .send()
        .await;
    call.expect(100).await;
    fh.stall(BACKUP, PRIMARY);
    let left = sent + (DECISION_DELAY + QUEUED_FOR).as_millis() as i64 - fh.now_ms();
    sip_clock::testkit::advance_settled(Duration::from_millis(left.unsigned_abs())).await;
    assert_eq!(requests_to(&fh, bob.addr(), "INVITE"), 0, "the dial waits on the outbox");
    let frozen = fh.now_ms();
    fh.mark(PRIMARY, None, "freeze", "the primary stops with its dial queued");
    pace.set(PRIMARY, Pace::Frozen);
    awake.hold();
    fh.stall(PRIMARY, BACKUP);
    let call_ref = w_b2.scan_one_backed_up(PRIMARY).await.expect("the dial reached the backup");

    advance_to(&fh, frozen, READ_DEAD_AT).await;
    fh.mark("proxy", None, "verdict", "the proxy reads the frozen primary dead");
    proxy.set_health(PRIMARY, WorkerHealth::Dead);
    advance_to(&fh, frozen, CANCELS_AT).await;
    let mut cancel = call.cancel().await;
    cancel.expect(200).await;
    call.expect(487).await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    bob.receive("CANCEL").await.respond(200, "OK").await;
    uas.respond(487, "Request Terminated").await;
    bob.receive("ACK").await;
    assert!(fh.now_ms() < frozen + THAWS_AT.as_millis() as i64, "ended before the thaw");
    advance_to(&fh, frozen, THAWS_AT).await;
    Cancelled { fh, alice, bob, proxy, w_b1, w_b2, call_ref, frozen }
}

/// The primary runs again: its running time, its router, its health.
fn thaw(c: &mut Cancelled) {
    c.fh.mark(PRIMARY, None, "thaw", "the primary runs again with its dial queued");
    c.w_b1.awake().expect("the primary replicates").release();
    c.fh.turn_points().router_pace().set(PRIMARY, Pace::Free);
    c.proxy.set_health(PRIMARY, WorkerHealth::Alive);
}

/// The callee holds the one INVITE the backup sent, and the call settles to
/// one CDR.
async fn assert_dialled_once(c: Cancelled, name: &str) {
    c.fh.advance(AFTER_HEAL).await;
    assert_eq!(requests_to(&c.fh, c.bob.addr(), "INVITE"), 1, "the callee is dialled once");
    settle_to_one_cdr(&c.fh, &[&c.alice, &c.bob], &[&c.w_b1, &c.w_b2], &c.call_ref).await;
    c.fh.assert_sip_rfc_clean(name);
    c.fh.tear_down().await;
}

/// The streams come back with the thaw.
#[tokio::test(start_paused = true)]
async fn a_dial_queued_at_the_freeze_stays_unsent_once_the_backup_ended_the_call() {
    let name = "thaw-dial-on-the-outbox";
    let mut c = cancelled_while_frozen(name).await;
    c.fh.heal(PRIMARY, BACKUP);
    thaw(&mut c);
    assert_dialled_once(c, name).await;
}

/// The streams come back 1 s after the thaw, inside the catch-up bound: the
/// write cap runs out before the backup's stream answers.
#[tokio::test(start_paused = true)]
async fn a_dial_queued_at_the_freeze_stays_unsent_when_the_stream_heals_late() {
    let name = "thaw-dial-on-the-outbox-late-heal";
    let mut c = cancelled_while_frozen(name).await;
    thaw(&mut c);
    advance_to(&c.fh, c.frozen, THAWS_AT + LATE_HEAL).await;
    c.fh.heal(PRIMARY, BACKUP);
    assert_dialled_once(c, name).await;
}
