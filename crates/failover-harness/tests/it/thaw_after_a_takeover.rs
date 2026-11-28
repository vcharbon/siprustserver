//! **A primary that thaws after its backup took its call over.** The primary
//! freezes alone, as a process its host stops: its router takes no turn, its
//! running time stops and its replication streams stall both ways. The proxy
//! reads it dead, the backup confirms the verdict on the silent stream and
//! takes the ringing call over on the callee's next 2xx copy; the call is set
//! up there. The primary thaws with the callee's 2xx copies queued from before
//! the takeover; its thaw fence holds them until the backup's stream answers a
//! request sent after the thaw (ADR-0045 item 12), so the backup's takeover
//! reaches the primary before anything the primary would send.
//!
//! ```text
//!   alice ─INVITE─▶ proxy ─▶ b1 ─INVITE─▶ bob, 180 back; replicated to b2
//!   F         b1 frozen: router, running time, both stream directions
//!   F+0.1 s   bob's 200 queued at b1, then its copies at F+0.6 s and F+1.6 s
//!   F+3 s     the proxy reads b1 dead; b2 confirms on the silent stream
//!   F+3.6 s   bob's 2xx copy ─▶ proxy ─▶ b2: taken over, 200 ─▶ alice, ACK
//!   F+8 s     b1 thaws; the proxy reads it alive; the streams come back with
//!             the thaw, or 1 s later (the axis)
//!   b1 catches up: the caller is answered once, the call lives to her BYE
//! ```
//!
//! Timing axes, from the freeze F: the freeze lasts 8 s, past the backup's
//! confirmation (the idle bound on a stream silent since F, then again on the
//! connect the stalled host takes) and under the loop-stall readiness
//! threshold (10 s). The heal comes with the thaw, or 1 s after it, inside the
//! catch-up bound (2 s). The verdict does not depend on the in-order draining
//! of the primary's queue: nothing of the call leaves the primary before its
//! backup's stream answers.
//!
//! Beyond the failover sweep: no sweep fault freezes a worker alone.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::ScriptedDecisionEngine;
use b2bua_harness::Pace;
use failover_harness::{FailoverHarness, ProxySut, ReplicatedB2buaSut, WorkerHealth};
use scenario_harness::{Agent, Dialog};

use crate::departure_support::{bring_up_deciding, call_id_placed_on};
use crate::inflight_resend::{settle_to_one_cdr, REPLICATE};

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";
const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";

const PRIMARY: &str = "b1";
const BACKUP: &str = "b2";
/// When the callee answers, after the freeze.
const ANSWERED_AT: Duration = Duration::from_millis(100);
/// RFC 3261 T1: the callee's 2xx goes again T1 after it first left, each
/// later copy twice the previous gap (§13.3.1.4).
const T1: Duration = Duration::from_millis(500);
/// When the proxy reads the frozen primary dead, after the freeze.
const READ_DEAD_AT: Duration = Duration::from_millis(3_000);
/// When the primary thaws, after the freeze.
const THAWS_AT: Duration = Duration::from_millis(8_000);
/// `B2BUA_THAW_CATCHUP_MS`, as it defaults.
const CATCH_UP: Duration = Duration::from_millis(2_000);
/// How long after the thaw a late heal comes: inside the catch-up bound.
const HEAL_INSIDE_THE_BOUND: Duration = Duration::from_millis(1_000);
const _: () = assert!(HEAL_INSIDE_THE_BOUND.as_millis() < CATCH_UP.as_millis());
/// How long the cells run on after the streams are back.
const LATE_HEAL: Duration = Duration::from_millis(3_000);

/// The cluster once the backup set the call up over the frozen primary.
struct TakenOver {
    fh: FailoverHarness,
    alice: Agent,
    bob: Agent,
    proxy: ProxySut,
    w_b1: ReplicatedB2buaSut,
    w_b2: ReplicatedB2buaSut,
    dialog: Dialog,
    call_ref: String,
    frozen: i64,
}

/// The 200 responses to an INVITE delivered to `to`.
fn answers_to(fh: &FailoverHarness, to: SocketAddr) -> usize {
    fh.sip_entries()
        .iter()
        .filter(|e| e.to == to && e.delivered && e.opens_with("SIP/2.0 200 "))
        .filter(|e| e.cseq_method().as_deref() == Some("INVITE"))
        .count()
}

/// The requests of `method` delivered to `to`.
fn requests_to(fh: &FailoverHarness, to: SocketAddr, method: &str) -> usize {
    let line = format!("{method} ");
    fh.sip_entries().iter().filter(|e| e.to == to && e.delivered && e.opens_with(&line)).count()
}

/// The SIP messages `from` sent.
fn sent_by(fh: &FailoverHarness, from: SocketAddr) -> usize {
    fh.sip_entries().iter().filter(|e| e.from == from).count()
}

/// Advance the paused clock to `at` after `origin`, epoch ms on `fh`'s clock.
async fn advance_to(fh: &FailoverHarness, origin: i64, at: Duration) {
    let left = origin + at.as_millis() as i64 - fh.now_ms();
    assert!(left > 0, "{at:?} after the freeze is still ahead: {left} ms");
    fh.advance(Duration::from_millis(left.unsigned_abs())).await;
}

/// The ringing call on the primary, frozen with the callee's answer and two
/// of its copies queued; the backup takes it over on the next copy and sets
/// it up. Returns at [`THAWS_AT`], the primary still frozen.
async fn taken_over_while_frozen(name: &str) -> TakenOver {
    let mut fh = FailoverHarness::new(name, &[PRIMARY, BACKUP]);
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let route = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.1", 5070));
    let (proxy, w_b1, w_b2) = bring_up_deciding(&mut fh, route).await;
    let pace = fh.turn_points().router_pace().clone();

    let mut call = alice
        .invite(&bob)
        .with_sdp(OFFER)
        .with_call_id(call_id_placed_on(PRIMARY, name))
        .through(proxy.addr())
        .send()
        .await;
    call.expect(100).await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    fh.advance(REPLICATE).await;
    let call_ref = w_b2.scan_one_backed_up(PRIMARY).await.expect("the call reached its backup");
    let hydrated = w_b2.metrics().repl_takeover_hydrated_total();

    let frozen = fh.now_ms();
    fh.mark(PRIMARY, None, "freeze", "the primary stops; its streams stall both ways");
    pace.set(PRIMARY, Pace::Frozen);
    w_b1.awake().expect("the primary replicates").hold();
    fh.stall(PRIMARY, BACKUP);
    fh.stall(BACKUP, PRIMARY);

    advance_to(&fh, frozen, ANSWERED_AT).await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    for copy in [1, 3] {
        advance_to(&fh, frozen, ANSWERED_AT + copy * T1).await;
        assert!(bob.repeat_unacked_finals().await, "the 2xx awaits its ACK");
    }
    advance_to(&fh, frozen, READ_DEAD_AT).await;
    fh.mark("proxy", None, "verdict", "the proxy reads the frozen primary dead");
    proxy.set_health(PRIMARY, WorkerHealth::Dead);
    advance_to(&fh, frozen, ANSWERED_AT + 7 * T1).await;
    assert!(bob.repeat_unacked_finals().await, "the 2xx awaits its ACK");
    call.expect(200).await;
    let dialog = call.ack().await;
    bob.receive("ACK").await;
    assert!(w_b2.metrics().repl_takeover_hydrated_total() > hydrated, "the backup took over");
    advance_to(&fh, frozen, THAWS_AT).await;
    TakenOver { fh, alice, bob, proxy, w_b1, w_b2, dialog, call_ref, frozen }
}

/// The primary runs again: its running time, its router, its health.
fn thaw(t: &mut TakenOver) {
    t.fh.mark(PRIMARY, None, "thaw", "the primary runs again with the 2xx copies queued");
    t.w_b1.awake().expect("the primary replicates").release();
    t.fh.turn_points().router_pace().set(PRIMARY, Pace::Free);
    t.proxy.set_health(PRIMARY, WorkerHealth::Alive);
}

/// The streams come back with the thaw: the backup's takeover reaches the
/// primary before its queued copies are taken, so the caller is answered
/// once, the callee gets no BYE, and the call lives to the caller's BYE with
/// one CDR.
#[tokio::test(start_paused = true)]
async fn a_primary_thawed_after_its_takeover_sends_nothing_its_backup_did_not() {
    let name = "thaw-answer-queued";
    let mut t = taken_over_while_frozen(name).await;
    t.fh.heal(PRIMARY, BACKUP);
    thaw(&mut t);
    t.fh.advance(LATE_HEAL).await;

    assert_eq!(answers_to(&t.fh, ALICE.parse().unwrap()), 1, "the caller is answered once");
    assert_eq!(requests_to(&t.fh, t.bob.addr(), "BYE"), 0, "the call lives on");
    scenario_harness::callflow::hangup(&mut t.dialog, &t.bob).await;
    settle_to_one_cdr(&t.fh, &[&t.alice, &t.bob], &[&t.w_b1, &t.w_b2], &t.call_ref).await;
    t.fh.assert_sip_rfc_clean(name);
}

/// The backup's stream is still down at the thaw and comes back inside the
/// catch-up bound: the primary sends nothing of the call until the stream
/// answers, then the call goes on as when the streams come back with the
/// thaw.
#[tokio::test(start_paused = true)]
async fn a_primary_thawed_with_its_backups_stream_down_waits_for_the_stream() {
    let name = "thaw-stream-down";
    let mut t = taken_over_while_frozen(name).await;
    let b1 = t.w_b1.sip_addr();
    let before = sent_by(&t.fh, b1);
    thaw(&mut t);
    advance_to(&t.fh, t.frozen, THAWS_AT + HEAL_INSIDE_THE_BOUND).await;
    assert_eq!(sent_by(&t.fh, b1), before, "nothing of the call leaves before the stream answers");
    t.fh.heal(PRIMARY, BACKUP);
    t.fh.advance(LATE_HEAL).await;

    assert_eq!(answers_to(&t.fh, ALICE.parse().unwrap()), 1, "the caller is answered once");
    assert_eq!(requests_to(&t.fh, t.bob.addr(), "BYE"), 0, "the call lives on");
    scenario_harness::callflow::hangup(&mut t.dialog, &t.bob).await;
    settle_to_one_cdr(&t.fh, &[&t.alice, &t.bob], &[&t.w_b1, &t.w_b2], &t.call_ref).await;
    t.fh.assert_sip_rfc_clean(name);
}
