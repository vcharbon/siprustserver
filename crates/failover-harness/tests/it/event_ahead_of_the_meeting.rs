//! **An event that reaches a returned primary ahead of its meeting with the
//! backup's copy is served.** The primary restarts at its address and parks
//! the calls it reads from its partition; the backup writes one it still
//! serves, behind that read. The proxy reads the primary alive before the
//! primary's own endpoint reads ready, so an event reaches a call whose
//! meeting the readmission gate holds (ADR-0055 §8). The copies meet ahead of
//! its turn (ADR-0045 item 12), which then runs on the met call: a CANCEL
//! reaches the callee, his refusal the caller, and an established call goes
//! on.
//!
//! ```text
//!   P departs · S takes the ringing call over
//!   P is back, its calls parked · bob ─183─▶ S, which writes
//!   the proxy reads P alive · alice ─CANCEL─▶ P, or bob ─486─▶ P
//!   the copies meet, the turn runs: CANCEL to bob, 486 to alice
//!   P's endpoint reads ready · S stands down
//! ```
//!
//! Timing axes: the backup's write [`WRITTEN`] after the restart, each
//! replication link [`LINK`] long; the proxy's verdict [`ALIVE`], the event
//! [`EVENT`] and the primary's own readiness [`READY`] after it. Each event is
//! played on the primary's few calls and on more than one batch of the bulk
//! reclaim.
//!
//! Beyond the failover sweep: a restart at the same address whose readiness
//! the proxy and the node read apart.

use std::time::Duration;

use failover_harness::{FailoverHarness, ReplicatedB2buaSut, WorkerHealth};
use scenario_harness::{Dialog, Inbound};
use sip_message::generators::InDialogMethod;

use crate::departure_support::{call_id_placed_on, kill_announced};
use crate::inflight_resend::settle_to_one_cdr;
use crate::ringing_call_taken_over_on_departure::{
    depart, place_ringing_for, Callee, Placed, ANSWER, OFFER,
};

/// The ring deadline, past every step of a cell.
pub(crate) const RING: Duration = Duration::from_secs(60);
/// One way of the replication between the two owners, inside the bound of one
/// round trip (`docs/guide/ha.md`, R1).
const LINK: u64 = 20;
/// The backup's write: past the primary's read of its partition, ahead of the
/// primary's own write at the backup.
pub(crate) const WRITTEN: Duration = Duration::from_millis(40);
/// The proxy reads the primary alive.
pub(crate) const ALIVE: Duration = Duration::from_millis(500);
/// The event reaches the primary.
pub(crate) const EVENT: Duration = Duration::from_millis(1_000);
/// The primary's own endpoint reads ready.
pub(crate) const READY: Duration = Duration::from_millis(1_500);
/// More calls than one batch of the bulk reclaim takes.
const PAST_A_BATCH: usize = 130;

/// `p`, with `n` more established calls placed on `b1`.
async fn with_crowd(p: &mut Placed, n: usize) -> Vec<Dialog> {
    let mut crowd = Vec::new();
    for i in 0..n {
        let call_id = call_id_placed_on("b1", &format!("crowd{i}"));
        let mut call = p
            .alice
            .invite(&p.bob)
            .with_sdp(OFFER)
            .identity(call_id, format!("a-crowd-{i}"))
            .through(p.proxy.addr())
            .send()
            .await;
        p.bob.receive("INVITE").await.respond(200, "OK").with_sdp(ANSWER).await;
        call.expect(200).await;
        crowd.push(call.ack().await);
        p.bob.receive("ACK").await;
    }
    p.fh.advance(Duration::from_millis(500)).await;
    crowd
}

/// `span` goes by a millisecond at a time, the proxy's verdict on `b1` the
/// cell's own.
pub(crate) async fn passes(span: Duration) {
    for _ in 0..span.as_millis() {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

/// `b1` restarts at its address, its own endpoint not ready.
pub(crate) async fn restarts(p: &mut Placed) {
    restart(&mut p.fh, &mut p.w_b1, &p.w_b2).await;
}

/// [`restarts`], of the bare cluster.
pub(crate) async fn restart(
    fh: &mut FailoverHarness,
    b1: &mut ReplicatedB2buaSut,
    b2: &ReplicatedB2buaSut,
) {
    fh.flap_not_ready("b1");
    let at = b1.restart_in_place().await;
    fh.note_worker_rebound("b1", at);
    b2.simulate_peer_added("b1");
    fh.delay("b1", "b2", LINK);
    fh.delay("b2", "b1", LINK);
}

/// The ringing call taken over by the backup, which writes it as the callee's
/// 183 reaches it behind the primary's read; the clock at [`EVENT`].
async fn written_behind_the_read(name: &str, crowd: usize) -> (Placed, Vec<Dialog>) {
    let mut p = place_ringing_for(name, Callee::Ringing, RING).await;
    let crowd = with_crowd(&mut p, crowd).await;
    depart(&mut p).await;
    restarts(&mut p).await;
    passes(WRITTEN).await;
    p.at_bob.respond(183, "Session Progress").with_sdp(ANSWER).await;
    p.ringing.expect(183).await;
    until_the_event(&mut p).await;
    (p, crowd)
}

/// From just past [`WRITTEN`] to [`EVENT`].
async fn until_the_event(p: &mut Placed) {
    passes(ALIVE - WRITTEN).await;
    p.proxy.set_health("b1", WorkerHealth::Alive);
    passes(EVENT - ALIVE).await;
    for call_ref in [&p.ringing_ref, &p.quiet_ref] {
        assert!(p.w_b1.parks(call_ref), "the primary read {call_ref} and holds it unarmed");
    }
}

/// The primary's own endpoint reads ready, and every call ends: the
/// established ones on the caller's BYE, one CDR each.
pub(crate) async fn ends(mut p: Placed, mut crowd: Vec<Dialog>) {
    passes(READY - EVENT).await;
    p.fh.flap_ready("b1");
    p.fh.advance(Duration::from_secs(2)).await;
    for dialog in std::iter::once(&mut p.quiet).chain(&mut crowd) {
        let mut bye = dialog.bye().await;
        p.bob.receive_tolerating("BYE", &["OPTIONS"]).await.respond(200, "OK").await;
        bye.expect_tolerating(200, &["OPTIONS"]).await;
    }
    for call_ref in [&p.ringing_ref, &p.quiet_ref] {
        settle_to_one_cdr(&p.fh, &[&p.alice, &p.bob], &[&p.w_b1, &p.w_b2], call_ref).await;
    }
    p.fh.tear_down().await;
    drop(p.proxy);
}

/// The caller gives up: the callee stops ringing at once.
async fn cancelled(name: &str, crowd: usize) {
    let (mut p, crowd) = written_behind_the_read(name, crowd).await;
    gives_up(&mut p).await;
    ends(p, crowd).await;
}

/// The caller CANCELs the ringing call, which the callee hears at once.
async fn gives_up(p: &mut Placed) {
    p.ringing.cancel().await.expect(200).await;
    p.ringing.expect(487).await;
    p.bob.receive_tolerating("CANCEL", &["OPTIONS"]).await.respond(200, "OK").await;
    p.at_bob.respond(487, "Request Terminated").await;
    p.bob.receive_tolerating("ACK", &["OPTIONS"]).await;
}

/// The callee refuses: the caller hears it at once.
async fn refused(name: &str, crowd: usize) {
    let (mut p, crowd) = written_behind_the_read(name, crowd).await;
    p.at_bob.respond(486, "Busy Here").await;
    p.bob.receive("ACK").await;
    p.ringing.expect(486).await;
    ends(p, crowd).await;
}

#[tokio::test(start_paused = true)]
async fn a_cancel_ahead_of_the_meeting_stops_the_ringing() {
    cancelled("cancel-ahead-of-the-meeting", 0).await;
}

#[tokio::test(start_paused = true)]
async fn a_cancel_ahead_of_the_meeting_stops_the_ringing_past_a_batch() {
    cancelled("cancel-ahead-of-the-meeting-past-a-batch", PAST_A_BATCH).await;
}

#[tokio::test(start_paused = true)]
async fn a_refusal_ahead_of_the_meeting_reaches_the_caller() {
    refused("refusal-ahead-of-the-meeting", 0).await;
}

#[tokio::test(start_paused = true)]
async fn a_refusal_ahead_of_the_meeting_reaches_the_caller_past_a_batch() {
    refused("refusal-ahead-of-the-meeting-past-a-batch", PAST_A_BATCH).await;
}

/// The established call the backup served and wrote goes on: the caller's next
/// INFO is relayed and answered, and no party is hung up on.
async fn served_on(name: &str, crowd: usize) {
    let mut p = place_ringing_for(name, Callee::Ringing, RING).await;
    let crowd = with_crowd(&mut p, crowd).await;
    depart(&mut p).await;
    info(&mut p).await;
    assert!(p.w_b2.serves(&p.quiet_ref), "the backup serves the established call");
    restarts(&mut p).await;
    passes(WRITTEN).await;
    info(&mut p).await;
    until_the_event(&mut p).await;
    info(&mut p).await;
    passes(READY - EVENT).await;
    for party in [&p.alice, &p.bob] {
        while let Some(inbound) = party.take_queued_inbound().await {
            let Inbound::Request(mut txn) = inbound else { continue };
            assert_eq!(txn.request().method().as_str(), "OPTIONS", "the call goes on");
            txn.respond(200, "OK").await;
        }
    }
    gives_up(&mut p).await;
    ends(p, crowd).await;
}

/// The caller's INFO on the established call, answered.
async fn info(p: &mut Placed) {
    let mut info = p.quiet.request(InDialogMethod::Info, None).await;
    p.bob.receive_tolerating("INFO", &["OPTIONS"]).await.respond(200, "OK").await;
    info.expect_tolerating(200, &["OPTIONS"]).await;
}

#[tokio::test(start_paused = true)]
async fn an_established_call_written_behind_the_read_goes_on() {
    served_on("info-ahead-of-the-meeting", 0).await;
}

#[tokio::test(start_paused = true)]
async fn an_established_call_written_behind_the_read_goes_on_past_a_batch() {
    served_on("info-ahead-of-the-meeting-past-a-batch", PAST_A_BATCH).await;
}

/// The callee's refusal of a re-INVITE the primary relayed before its death
/// reaches the caller, and the call goes on.
#[tokio::test(start_paused = true)]
async fn a_refused_reinvite_ahead_of_the_meeting_reaches_the_caller() {
    let mut p = place_ringing_for("reinvite-ahead-of-the-meeting", Callee::Ringing, RING).await;
    let mut round = p.quiet.reinvite(Some(OFFER)).await;
    let mut asked = p.bob.receive("INVITE").await;
    asked.respond(100, "Trying").await;
    p.fh.advance(Duration::from_millis(200)).await;
    kill_announced(&mut p.fh, &mut p.w_b1, &p.w_b2, "b1", &p.proxy).await;
    restarts(&mut p).await;
    passes(WRITTEN).await;
    info(&mut p).await;
    until_the_event(&mut p).await;
    asked.respond(488, "Not Acceptable Here").await;
    p.bob.receive("ACK").await;
    round.expect(488).await;
    gives_up(&mut p).await;
    ends(p, Vec::new()).await;
}
