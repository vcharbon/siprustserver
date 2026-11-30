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

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::ScriptedDecisionEngine;
use b2bua_harness::Pace;
use failover_harness::{FailoverHarness, Incident, ProxySut, ReplicatedB2buaSut, WorkerHealth};
use scenario_harness::{Agent, Dialog};

use crate::departure_support::{bring_up_deciding, call_id_placed_on, CountedDecision};
use crate::diverged_end::{answer, Ended};
use crate::inflight_resend::{settle_to_one_cdr, REPLICATE};

pub(crate) const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
pub(crate) const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";
const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";

const PRIMARY: &str = "b1";
const BACKUP: &str = "b2";
/// When the callee answers, after the freeze.
const ANSWERED_AT: Duration = Duration::from_millis(100);
/// RFC 3261 T1: the callee's 2xx goes again T1 after it first left, each
/// later copy twice the previous gap (§13.3.1.4).
pub(crate) const T1: Duration = Duration::from_millis(500);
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
pub(crate) fn answers_to(fh: &FailoverHarness, to: SocketAddr) -> usize {
    fh.sip_entries()
        .iter()
        .filter(|e| e.to == to && e.delivered && e.opens_with("SIP/2.0 200 "))
        .filter(|e| e.cseq_method().as_deref() == Some("INVITE"))
        .count()
}

/// The requests of `method` delivered to `to`.
pub(crate) fn requests_to(fh: &FailoverHarness, to: SocketAddr, method: &str) -> usize {
    let line = format!("{method} ");
    fh.sip_entries().iter().filter(|e| e.to == to && e.delivered && e.opens_with(&line)).count()
}

/// The SIP messages `from` sent.
fn sent_by(fh: &FailoverHarness, from: SocketAddr) -> usize {
    fh.sip_entries().iter().filter(|e| e.from == from).count()
}

/// Advance the paused clock to `at` after `origin`, epoch ms on `fh`'s clock.
pub(crate) async fn advance_to(fh: &FailoverHarness, origin: i64, at: Duration) {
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

/// How long after the thaw the primary's endpoint reads ready again: its
/// readiness probe answers once the process runs.
const READY_AFTER_THAW: Duration = Duration::from_millis(30);

/// The primary's readiness probe goes unanswered through the freeze, so its
/// endpoint reads not ready from the verdict until just after the thaw; the
/// streams come back with the thaw. The backup's takeover reaches the
/// primary while its readmission gate is closed, and still before anything
/// the primary would send: the caller is answered once, the callee gets no
/// BYE, and the call lives to the caller's BYE with one CDR.
#[tokio::test(start_paused = true)]
async fn a_primary_thawed_not_ready_after_its_takeover_sends_nothing_its_backup_did_not() {
    let name = "thaw-answer-queued-not-ready";
    let mut t = taken_over_while_frozen(name).await;
    t.fh.flap_not_ready(PRIMARY);
    t.fh.heal(PRIMARY, BACKUP);
    thaw(&mut t);
    t.fh.advance(READY_AFTER_THAW).await;
    t.fh.flap_ready(PRIMARY);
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

/// How long after the thaw a heal past the catch-up bound comes.
const HEAL_PAST_THE_BOUND: Duration = Duration::from_millis(3_000);
const _: () = assert!(HEAL_PAST_THE_BOUND.as_millis() > CATCH_UP.as_millis());

/// How long the parties have to see the diverged call ended.
const END_WITHIN: Duration = Duration::from_secs(40);

/// The parties answer what the clean end of the diverged call sends them,
/// the caller ACKing each copy of the 2xx in her dialog still up, for
/// [`END_WITHIN`]. Returns what each took, `(caller, callee)`.
async fn answer_the_clean_end(t: &mut TakenOver) -> (Ended, Ended) {
    let mut ended = (HashSet::new(), HashSet::new());
    let mut took = (Ended::default(), Ended::default());
    let mut elapsed = Duration::ZERO;
    while elapsed < END_WITHIN {
        let repeats = answer(&t.alice, &mut ended.0, &mut took.0).await;
        for _ in 0..repeats {
            t.dialog.ack(None).await;
        }
        answer(&t.bob, &mut ended.1, &mut took.1).await;
        t.fh.advance(Duration::from_millis(100)).await;
        elapsed += Duration::from_millis(100);
    }
    took
}

/// **Past the catch-up bound.** The backup's stream is still down when the
/// bound runs out: the primary's held work proceeds, it takes the callee's
/// queued 2xx copies and answers the caller again under the tag she holds,
/// and the two copies diverged. Once the stream comes back they meet and each
/// worker ends the call cleanly from the union of both (ADR-0055 §7): the
/// healed split's declared window, where a party may take a BYE from each
/// worker at one CSeq (`W-split-two-byes`, `W-split-cseq`), the later one
/// answered 481. Both parties' dialogs end and the call settles to one CDR.
///
/// Timing axes, from the freeze F: as the other cells to the thaw at F+8 s;
/// the heal at F+11 s, 1 s past the catch-up bound.
#[tokio::test(start_paused = true)]
async fn a_primary_thawed_past_the_catch_up_bound_ends_the_call_as_a_healed_split() {
    let name = "thaw-past-the-bound";
    let mut t = taken_over_while_frozen(name).await;
    thaw(&mut t);
    advance_to(&t.fh, t.frozen, THAWS_AT + HEAL_PAST_THE_BOUND).await;
    t.fh.strike(Incident::SplitHealed);
    t.fh.heal(PRIMARY, BACKUP);
    let (caller, callee) = answer_the_clean_end(&mut t).await;

    assert!(caller.first_bye_cseq.is_some(), "the caller's dialog is ended");
    assert!(callee.first_bye_cseq.is_some(), "the callee's dialog is ended");
    settle_to_one_cdr(&t.fh, &[&t.alice, &t.bob], &[&t.w_b1, &t.w_b2], &t.call_ref).await;
    t.fh.assert_sip_rfc_clean(name);
}

/// The To tags of the 200 responses to an INVITE delivered to `to`.
fn answer_tags(fh: &FailoverHarness, to: SocketAddr) -> Vec<String> {
    let mut tags: Vec<String> = fh
        .sip_entries()
        .iter()
        .filter(|e| e.to == to && e.delivered && e.opens_with("SIP/2.0 200 "))
        .filter(|e| e.cseq_method().as_deref() == Some("INVITE"))
        .filter_map(|e| to_tag(&e.raw))
        .collect();
    tags.dedup();
    tags
}

/// The tag of the To header of the message `raw`.
fn to_tag(raw: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(raw);
    let to = text.lines().find(|l| {
        let l = l.to_ascii_lowercase();
        l.starts_with("to:") || l.starts_with("t:")
    })?;
    let tag = to.split(";tag=").nth(1)?;
    Some(tag.split([';', ' ', '\r']).next().unwrap_or(tag).to_string())
}

/// How long after the callee's answer the primary freezes: no acknowledgement
/// of its write reached the primary and the write cap has not run out, so the
/// caller's 200 and the callee's ACK are still queued on the call's outbox.
const QUEUED_FOR: Duration = Duration::from_millis(20);

/// Where the primary's write of the callee's answer stands at the freeze.
#[derive(Clone, Copy, PartialEq, Eq)]
enum AnswerWrite {
    /// The write reached the backup; the backup's acknowledgement is held.
    Reached,
    /// The write never left the primary: its stream to the backup is held.
    Unsent,
}

/// **An answer queued on the outbox at the freeze.** The callee answers and
/// the primary writes the answer; the write reaches the backup, but the
/// backup's acknowledgement is held, so the caller's 200 and the callee's ACK
/// wait on the primary's outbox for the write to be applied. The primary
/// freezes with them queued. The proxy reads it dead, the backup confirms on
/// the silent stream and takes the answered call over on the callee's next
/// 2xx copy, the answer recorded in the write it applied. The primary thaws
/// with the streams back: the caller holds one dialog, answered under one
/// tag, the callee gets no BYE, and the call lives to the caller's BYE with
/// one CDR.
///
/// Timing axes, from the freeze F: the answer and its write at F−20 ms, the
/// backup's acknowledgement held from before the answer to the heal; the
/// freeze lasts 8 s; the heal comes with the thaw. The queued entry and the
/// backup's takeover write meet at the thaw in either order.
#[tokio::test(start_paused = true)]
async fn an_answer_queued_on_the_outbox_at_the_freeze_answers_the_caller_once() {
    answer_on_the_outbox_at_the_freeze("thaw-answer-on-the-outbox", AnswerWrite::Reached).await;
}

/// **An answer written but unsent at the freeze.** As above, but the
/// primary's stream to the backup is held from before the answer, so the
/// primary's write of the answer never reached the backup: the backup takes
/// the ringing call over on the callee's next 2xx copy and writes the answer
/// itself, and the primary's write and the backup's each record an answer
/// the other never read. Nothing of the primary's write left it: the caller
/// holds one dialog, answered under one tag, neither party gets a BYE, and
/// the call lives to the caller's BYE with one CDR.
///
/// Timing axes, from the freeze F: the answer and its write at F−20 ms, both
/// stream directions held from before the answer to the heal; the freeze
/// lasts 8 s; the heal comes with the thaw.
#[tokio::test(start_paused = true)]
#[ignore = "open: the copies diverge, and the meeting ends the call (ADR-0055 §7); the \
            primary's write whose effects never left would have to yield to the backup's on \
            both nodes, a rule the meeting does not have"]
async fn an_answer_written_but_unsent_at_the_freeze_answers_the_caller_once() {
    answer_on_the_outbox_at_the_freeze("thaw-answer-unsent", AnswerWrite::Unsent).await;
}

/// The cells above, the primary's write of the answer standing as `write`
/// at the freeze.
async fn answer_on_the_outbox_at_the_freeze(name: &str, write: AnswerWrite) {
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

    fh.stall(BACKUP, PRIMARY);
    if write == AnswerWrite::Unsent {
        fh.stall(PRIMARY, BACKUP);
    }
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    sip_clock::testkit::advance_settled(QUEUED_FOR).await;
    assert_eq!(answers_to(&fh, ALICE.parse().unwrap()), 0, "the caller's 200 waits on the outbox");
    let frozen = fh.now_ms();
    fh.mark(PRIMARY, None, "freeze", "the primary stops with the caller's 200 queued");
    pace.set(PRIMARY, Pace::Frozen);
    w_b1.awake().expect("the primary replicates").hold();
    if write == AnswerWrite::Reached {
        fh.stall(PRIMARY, BACKUP);
    }

    for copy in [1, 3] {
        advance_to(&fh, frozen, copy * T1).await;
        assert!(bob.repeat_unacked_finals().await, "the 2xx awaits its ACK");
    }
    advance_to(&fh, frozen, READ_DEAD_AT).await;
    fh.mark("proxy", None, "verdict", "the proxy reads the frozen primary dead");
    proxy.set_health(PRIMARY, WorkerHealth::Dead);
    advance_to(&fh, frozen, 7 * T1).await;
    assert!(bob.repeat_unacked_finals().await, "the 2xx awaits its ACK");
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    assert!(w_b2.metrics().repl_takeover_hydrated_total() > hydrated, "the backup took over");
    advance_to(&fh, frozen, THAWS_AT).await;

    fh.heal(PRIMARY, BACKUP);
    fh.mark(PRIMARY, None, "thaw", "the primary runs again with the caller's 200 queued");
    w_b1.awake().expect("the primary replicates").release();
    pace.set(PRIMARY, Pace::Free);
    proxy.set_health(PRIMARY, WorkerHealth::Alive);
    fh.advance(LATE_HEAL).await;

    assert_eq!(answer_tags(&fh, ALICE.parse().unwrap()).len(), 1, "one dialog answers the caller");
    if write == AnswerWrite::Unsent {
        assert_eq!(answers_to(&fh, ALICE.parse().unwrap()), 1, "the caller is answered once");
    }
    assert_eq!(requests_to(&fh, alice.addr(), "BYE"), 0, "the caller's call lives on");
    assert_eq!(requests_to(&fh, bob.addr(), "BYE"), 0, "the call lives on");
    scenario_harness::callflow::hangup(&mut dialog, &bob).await;
    settle_to_one_cdr(&fh, &[&alice, &bob], &[&w_b1, &w_b2], &call_ref).await;
    fh.assert_sip_rfc_clean(name);
}

/// How long the routing decision takes to answer.
const DECISION_DELAY: Duration = Duration::from_millis(500);
/// From the INVITE to the freeze: the primary's consult is in flight.
const CONSULT_IN_FLIGHT: Duration = Duration::from_millis(200);
/// When the primary thaws, after the freeze with its decision in flight:
/// past the backup's confirmation and its dial.
const THAWS_DECIDING_AT: Duration = Duration::from_millis(4_000);

/// The workers that sent an INVITE toward the callee, by port.
fn dialled_by(fh: &FailoverHarness, proxy: SocketAddr, workers: &[SocketAddr]) -> Vec<u16> {
    let mut ports: Vec<u16> = fh
        .sip_entries()
        .iter()
        .filter(|e| e.to == proxy && workers.contains(&e.from) && e.opens_with("INVITE "))
        .map(|e| e.from.port())
        .collect();
    ports.dedup();
    ports
}

/// **A decision in flight at the freeze.** The primary's routing decision
/// answers while it is frozen, and the turn that dials the callee waits on
/// its frozen run. The proxy reads the primary dead, and the backup, its
/// stream from the primary cut, confirms at once, takes the undecided call
/// over inside the start bound (ADR-0070), asks the decision again and dials
/// the callee, who rings. The primary thaws with the replication path back:
/// it catches up before it dials, so the callee is dialled by one worker, the
/// call is answered once and lives to the caller's BYE with one CDR.
#[tokio::test(start_paused = true)]
async fn a_decision_answered_while_the_primary_was_frozen_dials_the_callee_once() {
    let name = "thaw-decision-in-flight";
    let mut fh = FailoverHarness::new(name, &[PRIMARY, BACKUP]);
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let route = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.1", 5070));
    let (decision, _consults) = CountedDecision::counting(route, DECISION_DELAY);
    let (proxy, w_b1, w_b2) = bring_up_deciding(&mut fh, decision).await;
    let pace = fh.turn_points().router_pace().clone();
    let awake = w_b1.awake().expect("the primary replicates");

    let mut call = alice
        .invite(&bob)
        .with_sdp(OFFER)
        .with_call_id(call_id_placed_on(PRIMARY, name))
        .through(proxy.addr())
        .send()
        .await;
    call.expect(100).await;
    fh.advance(CONSULT_IN_FLIGHT).await;
    let call_ref = w_b2.scan_one_backed_up(PRIMARY).await.expect("the call reached its backup");
    let frozen = fh.now_ms();
    fh.mark(PRIMARY, None, "freeze", "the primary stops with its consult in flight");
    pace.set(PRIMARY, Pace::Frozen);
    awake.hold();
    fh.partition(PRIMARY, BACKUP);
    fh.mark("proxy", None, "verdict", "the proxy reads the frozen primary dead");
    proxy.set_health(PRIMARY, WorkerHealth::Dead);

    let mut uas = bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    assert!(w_b2.serves(&call_ref), "the backup dialled the callee");
    advance_to(&fh, frozen, THAWS_DECIDING_AT).await;
    fh.mark(PRIMARY, None, "thaw", "the primary runs again; its dial waits on the catch-up");
    fh.heal(PRIMARY, BACKUP);
    awake.release();
    pace.set(PRIMARY, Pace::Free);
    proxy.set_health(PRIMARY, WorkerHealth::Alive);
    fh.advance(LATE_HEAL).await;
    let workers = [w_b1.sip_addr(), w_b2.sip_addr()];
    assert_eq!(dialled_by(&fh, proxy.addr(), &workers).len(), 1, "one worker dials the callee");

    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    fh.advance(Duration::from_millis(500)).await;
    assert_eq!(answers_to(&fh, ALICE.parse().unwrap()), 1, "the caller is answered once");
    scenario_harness::callflow::hangup(&mut dialog, &bob).await;
    settle_to_one_cdr(&fh, &[&alice, &bob], &[&w_b1, &w_b2], &call_ref).await;
    fh.assert_sip_rfc_clean(name);
}
