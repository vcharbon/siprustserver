//! **What a call's last turn composed leaves from its restarted primary.** A
//! turn's write reaches the backup before its messages leave (ADR-0055 §3).
//! The turn that ends the call is applied at the backup, and the primary dies
//! before the backup's report of it: the answer of the request that ended the
//! call, and the request that ends the other leg, never left. The primary
//! restarts in place ahead of any dead verdict and takes back the ending body.
//! It sends both as the record holds them and ends the call: the sender's
//! copy draws the final it is owed (RFC 3261 §17.2.2), and the other party
//! learns the call is over (§15).
//!
//! ```text
//!   P takes the BYE (or the CANCEL), writes the ending call · S applies it
//!   P dies with its 200 and its BYE (or its CANCEL) held, restarts in place
//!   P restores the ending call: 200 to the sender, BYE (CANCEL) to the other
//!   one CDR, nothing left on either worker
//! ```
//!
//! The callee who answered nothing before the caller gave up has his CANCEL
//! held at the primary (§9.1), and the restarted one holds it still.
//!
//! The timing axes: each replication frame takes 20 ms each way; the kill
//! lands at the instant the backup applied the ending turn's write, its report
//! not yet sent, or, a CANCEL held, once the turn is over; the backup takes nothing over, no verdict on the primary
//! being taken; the primary's own endpoint reads ready throughout, so nothing
//! waits for its gate.
//!
//! Beyond the failover sweep: its rebooted primary returns behind the
//! backup's takeover, never ahead of it.

use std::time::Duration;

use call::{Call, CallModelState};
use failover_harness::HeldTurn;
use scenario_harness::{ClientInvite, Dialog, ServerTxn};
use sip_message::generators::InDialogMethod;
use sip_message::Method;

use crate::away_backup_support::{resend_while_unanswered, ANSWER};
use crate::inflight_resend::last_request_sent;
use crate::restart_ahead_support::{Scene, BACKUP, PRIMARY};

/// The delay of each replication stream between the two workers, each way.
const ONE_WAY_MS: u64 = 20;
/// The restarted primary's whole bootstrap over that link, with room.
const RESTORED_WITHIN: Duration = Duration::from_secs(5);
/// RFC 3261 T1, Timer E's first interval (§17.1.2.2).
const T1: Duration = Duration::from_millis(500);
/// 64·T1, when the repeats of an unacknowledged 2xx end (§13.3.1.4).
const GIVEN_UP: Duration = Duration::from_secs(32);

/// The parties' dialogs of a call answered on the primary, over the slow link.
async fn established(s: &mut Scene) -> (Dialog, Dialog, String) {
    let (mut call, mut uas, call_ref) = s.ringing().await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let bobs = uas.dialog();
    let alices = call.ack().await;
    s.bob.receive("ACK").await;
    slow_link(s).await;
    (alices, bobs, call_ref)
}

async fn slow_link(s: &mut Scene) {
    s.fh.delay(PRIMARY, BACKUP, ONE_WAY_MS);
    s.fh.delay(BACKUP, PRIMARY, ONE_WAY_MS);
    s.fh.advance(T1).await;
}

/// The primary dies where the backup applied the ending turn's write, `held`
/// there, and restarts: nothing of that turn has left it.
async fn dies_before_the_report(s: &mut Scene, held: HeldTurn, since: usize) {
    assert_eq!(held.node, BACKUP, "the write is applied at the backup");
    let (alice, bob) = (s.alice.addr(), s.bob.addr());
    let left = [s.reached(alice, since), s.reached(bob, since)].concat();
    assert!(left.is_empty(), "the ending turn sent nothing before its report: {left:?}");
    s.restart_the_primary().await;
    held.release();
    s.primary_ready_within(RESTORED_WITHIN).await;
}

/// Whether `call`'s record holds, as they left it or were to leave it, the
/// final of the BYE it took and the BYE it sends its other leg.
fn holds_both_sides_of_the_hangup(call: &Call) -> bool {
    let answered = call.answered.iter().any(|a| a.method == "BYE" && a.response.is_some());
    let sent = call::helpers::every_record(call)
        .any(|(_, _, r)| r.method == "BYE" && r.sent.as_ref().is_some_and(|s| !s.image.is_empty()));
    answered && sent
}

#[tokio::test(start_paused = true)]
async fn a_callers_bye_applied_before_the_restart_is_answered_and_ends_the_callee() {
    let name = "callers-bye-applied-before-the-restart";
    let mut s = Scene::start(name).await;
    let (mut alices, _bobs, call_ref) = established(&mut s).await;

    let reached = s.arm_next_apply(&call_ref);
    let mut bye = alices.bye().await;
    let since = s.recorded();
    let held = reached.await.expect("the backup applies the BYE's turn");
    let replica = s.replica(&call_ref).await;
    assert!(holds_both_sides_of_the_hangup(&replica), "the record holds the 200 and the BYE");
    dies_before_the_report(&mut s, held, since).await;

    s.fh.advance(T1).await;
    resend_while_unanswered(&s.fh, &s.alice, &Method::Bye).await;
    bye.expect(200).await;
    s.bob.receive("BYE").await.respond(200, "OK").await;
    s.ends(name, &call_ref).await;
}

#[tokio::test(start_paused = true)]
async fn a_callees_bye_applied_before_the_restart_is_answered_and_ends_the_caller() {
    let name = "callees-bye-applied-before-the-restart";
    let mut s = Scene::start(name).await;
    let (_alices, mut bobs, call_ref) = established(&mut s).await;

    let reached = s.arm_next_apply(&call_ref);
    let mut bye = bobs.bye().await;
    let since = s.recorded();
    let held = reached.await.expect("the backup applies the BYE's turn");
    let replica = s.replica(&call_ref).await;
    assert!(holds_both_sides_of_the_hangup(&replica), "the record holds the 200 and the BYE");
    dies_before_the_report(&mut s, held, since).await;

    s.fh.advance(T1).await;
    resend_while_unanswered(&s.fh, &s.bob, &Method::Bye).await;
    bye.expect(200).await;
    s.alice.receive("BYE").await.respond(200, "OK").await;
    s.ends(name, &call_ref).await;
}

/// The caller hangs up while the callee rings: her 200 and her 487 died with
/// the primary, and so did the CANCEL of the callee's INVITE, who rings on
/// unless it leaves. His ringing is on record, so the CANCEL leaves with no
/// INVITE ahead of it (RFC 3261 §9.1), repeated on Timer E until he answers
/// it, and his 487 is ACKed.
#[tokio::test(start_paused = true)]
async fn a_callers_cancel_applied_before_the_restart_is_answered_and_stops_the_ringing() {
    let name = "callers-cancel-applied-before-the-restart";
    let mut s = Scene::start(name).await;
    let (mut call, mut uas, call_ref) = s.ringing().await;
    slow_link(&mut s).await;

    let reached = s.arm_next_apply(&call_ref);
    let mut cancel = call.cancel().await;
    let since = s.recorded();
    let held = reached.await.expect("the backup applies the CANCEL's turn");
    dies_before_the_report(&mut s, held, since).await;

    s.fh.advance(T1).await;
    let (copy, to) = last_request_sent(&s.fh, s.alice.addr(), &Method::Cancel);
    s.alice.try_send_datagram(&copy, to).await.expect("the caller repeats her CANCEL");
    cancel.expect(200).await;
    call.expect(487).await;
    s.bob.receive("CANCEL").await.respond(200, "OK").await;
    uas.respond(487, "Request Terminated").await;
    s.bob.receive("ACK").await;
    s.fh.advance(2 * T1).await;
    let to_bob = s.reached(s.bob.addr(), since);
    let mut methods: Vec<_> = to_bob.iter().filter_map(|line| line.split(' ').next()).collect();
    methods.dedup();
    assert_eq!(methods, ["CANCEL", "ACK"], "no INVITE rings him anew: {to_bob:?}");
    s.ends(name, &call_ref).await;
}

/// The caller hangs up on a callee who answered nothing, and the primary
/// restarts: the CANCEL waits for his ringing, which it stops (RFC 3261 §9.1).
/// He takes the INVITE once more, in case he rang while no worker heard him.
#[tokio::test(start_paused = true)]
async fn a_cancel_held_for_a_silent_callee_leaves_the_restarted_primary_when_he_rings() {
    let name = "held-cancel-leaves-the-restarted-primary";
    let mut s = Scene::start(name).await;
    let (mut uas, call_ref, since) = cancelled_before_a_word(&mut s).await;

    uas.respond(180, "Ringing").await;
    s.bob.receive_absorbing("CANCEL", &["INVITE"]).await.respond(200, "OK").await;
    uas.respond(487, "Request Terminated").await;
    s.bob.receive("ACK").await;
    nothing_but(&s, since, &["INVITE", "CANCEL", "ACK"]).await;
    s.ends(name, &call_ref).await;
}

/// He refuses the call instead: his final is ACKed (RFC 3261 §17.1.1.3), and
/// the CANCEL never leaves (§9.2).
#[tokio::test(start_paused = true)]
async fn a_final_of_a_cancelled_callee_is_acked_by_the_restarted_primary() {
    let name = "refusal-acked-by-the-restarted-primary";
    let mut s = Scene::start(name).await;
    let (mut uas, call_ref, since) = cancelled_before_a_word(&mut s).await;

    uas.respond(486, "Busy Here").await;
    s.bob.receive_absorbing("ACK", &["INVITE"]).await;
    nothing_but(&s, since, &["INVITE", "ACK"]).await;
    s.ends(name, &call_ref).await;
}

/// He rings while the primary is down, and once: the INVITE's copy draws that
/// 180 again (RFC 3261 §17.2.1), and the CANCEL leaves.
#[tokio::test(start_paused = true)]
async fn a_callee_who_rang_while_no_worker_heard_is_cancelled_by_the_restarted_primary() {
    let name = "unheard-ringing-cancelled-by-the-restarted-primary";
    let mut s = Scene::start(name).await;
    let (mut uas, call_ref) = given_up_before_a_word(&mut s).await;
    let since = s.recorded();

    s.primary.crash();
    uas.respond(180, "Ringing").await;
    s.fh.advance(Duration::from_millis(100)).await;
    s.primary.restart_in_place().await;
    s.primary_ready_within(RESTORED_WITHIN).await;
    s.bob.receive("CANCEL").await.respond(200, "OK").await;
    uas.respond(487, "Request Terminated").await;
    s.bob.receive("ACK").await;
    nothing_but(&s, since, &["INVITE", "CANCEL", "ACK"]).await;
    s.ends(name, &call_ref).await;
}

/// He rings 40 s after he was dialled: the CANCEL is still held for him.
#[tokio::test(start_paused = true)]
async fn a_cancel_held_past_timer_b_leaves_the_restarted_primary_when_he_rings() {
    let name = "cancel-held-past-timer-b-leaves-the-restarted-primary";
    let mut s = Scene::start(name).await;
    let (mut uas, call_ref, since) = cancelled_before_a_word(&mut s).await;

    s.fh.advance(Duration::from_secs(40)).await;
    uas.respond(180, "Ringing").await;
    s.bob.receive_absorbing("CANCEL", &["INVITE"]).await.respond(200, "OK").await;
    uas.respond(487, "Request Terminated").await;
    s.bob.receive("ACK").await;
    nothing_but(&s, since, &["INVITE", "CANCEL", "ACK"]).await;
    s.ends(name, &call_ref).await;
}

/// The callee's INVITE, unanswered, of a call its caller cancelled.
async fn given_up_before_a_word(s: &mut Scene) -> (ServerTxn, String) {
    let (mut call, uas, call_ref) = s.unanswered().await;
    slow_link(s).await;
    call.cancel().await.expect(200).await;
    call.expect(487).await;
    s.fh.advance(Duration::from_millis(100)).await;
    s.bob.drain().await;
    (uas, call_ref)
}

/// [`given_up_before_a_word`], the primary restarted in place since; and where
/// the trace then stood.
async fn cancelled_before_a_word(s: &mut Scene) -> (ServerTxn, String, usize) {
    let (uas, call_ref) = given_up_before_a_word(s).await;
    let since = s.recorded();
    s.restart_the_primary().await;
    s.primary_ready_within(RESTORED_WITHIN).await;
    (uas, call_ref, since)
}

/// Since `since` the callee took `methods` alone, their repeats apart.
async fn nothing_but(s: &Scene, since: usize, methods: &[&str]) {
    s.fh.advance(2 * T1).await;
    let to_bob = s.reached(s.bob.addr(), since);
    let mut took: Vec<_> = to_bob.iter().filter_map(|line| line.split(' ').next()).collect();
    took.dedup();
    assert_eq!(took, methods, "{to_bob:?}");
}

/// A call the callee answered and hung up before the caller's ACK, its
/// primary restarted in place since: the caller's pending INVITE. Her BYE
/// waits for her ACK or the end of the 2xx's repeats (RFC 3261 §15).
async fn hung_up_before_her_ack(s: &mut Scene) -> (ClientInvite, String) {
    let (mut call, mut uas, call_ref) = s.ringing().await;
    slow_link(s).await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut bye = uas.dialog().bye().await;
    s.bob.receive("ACK").await;
    bye.expect(200).await;
    s.fh.advance(Duration::from_millis(100)).await;
    s.restart_the_primary().await;
    s.primary_ready_within(RESTORED_WITHIN).await;
    (call, call_ref)
}

#[tokio::test(start_paused = true)]
async fn a_caller_who_acks_after_the_restart_is_byed_on_her_ack() {
    let name = "caller-acks-after-the-restart";
    let mut s = Scene::start(name).await;
    let (mut call, call_ref) = hung_up_before_her_ack(&mut s).await;

    let _alices = call.ack().await;
    s.alice.receive("BYE").await.respond(200, "OK").await;
    s.ends(name, &call_ref).await;
}

#[tokio::test(start_paused = true)]
async fn a_caller_who_never_acks_is_byed_after_the_restart_when_her_2xx_is_given_up() {
    let name = "caller-never-acks-after-the-restart";
    let mut s = Scene::start(name).await;
    s.fh.allow_rfc_violation(
        "no-ack-to-dialog-creating-2xx",
        "alice deliberately never ACKs: the BYE behind her ACK is under test",
    );
    let (_call, call_ref) = hung_up_before_her_ack(&mut s).await;

    let is_bye = |line: &String| line.starts_with("BYE ");
    let since = s.recorded();
    s.fh.advance(GIVEN_UP - 2 * T1).await;
    assert!(!s.reached(s.alice.addr(), since).iter().any(is_bye), "no BYE ahead of her ACK");
    assert!(s.alice.drain_tu().await > 0, "her 200 is repeated until then");
    s.fh.advance(T1).await;
    s.alice.receive("BYE").await.respond(200, "OK").await;
    s.ends(name, &call_ref).await;
}

/// The primary is away past both the end of her 2xx's repeats and the
/// teardown's backstop: her BYE leaves as the call is taken back, behind the
/// 200's last repeat.
#[tokio::test(start_paused = true)]
async fn a_caller_who_never_acks_is_byed_by_a_primary_back_after_the_give_up() {
    let name = "caller-never-acks-primary-back-late";
    let mut s = Scene::start(name).await;
    s.fh.allow_rfc_violation(
        "no-ack-to-dialog-creating-2xx",
        "alice deliberately never ACKs: the BYE behind her ACK is under test",
    );
    let (mut call, call_ref) = hung_up_before_her_ack(&mut s).await;
    s.fh.advance(GIVEN_UP - 5 * T1).await;
    s.primary.crash();
    s.fh.advance(10 * T1).await;
    s.alice.drain_tu().await;

    s.primary.restart_in_place().await;
    s.primary_ready_within(RESTORED_WITHIN).await;
    call.expect(200).await;
    s.alice.receive("BYE").await.respond(200, "OK").await;
    s.ends(name, &call_ref).await;
}

/// The callee goes silent as he rings: the caller's early UPDATE times out
/// toward him and begins the termination, her INVITE unanswered. The primary
/// restarted meanwhile answers it as the call ends (RFC 3261 §13.3.1).
#[tokio::test(start_paused = true)]
async fn a_caller_unanswered_as_her_call_ends_draws_its_final_after_the_restart() {
    let name = "caller-unanswered-as-her-call-ends";
    let mut s = Scene::start(name).await;
    let (mut call, _uas, call_ref) = s.ringing().await;
    let tag = call.early_remote_tag().to_string();
    let _update = call.send_request(InDialogMethod::Update).with_to_tag(&tag).send().await;
    s.fh.advance(GIVEN_UP + T1).await;
    let live = s.primary.live_call(&call_ref).expect("the primary serves the call");
    assert_eq!(live.state, CallModelState::Terminating);

    s.restart_the_primary().await;
    s.primary_ready_within(RESTORED_WITHIN).await;
    s.fh.advance(GIVEN_UP).await;
    call.expect(503).await;
    s.ends(name, &call_ref).await;
}
