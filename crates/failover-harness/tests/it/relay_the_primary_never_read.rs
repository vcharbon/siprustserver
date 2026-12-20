//! **A non-INVITE request the backup's copy relays, which its primary never
//! reads.** Behind a two-plane partition (ADR-0014) the proxy misroutes the
//! caller's INFO to the backup while the primary lives, and the replication
//! is held both ways: the backup's stream confirms the primary dead, and the
//! copy relays the INFO, the callee holding its answer. The primary's writes
//! then reach the copy again while the copy's stay held from the primary,
//! which relays the callee's INFO on its own: each copy made a compared write
//! the other never read, so they diverged (ADR-0055 §7), and the copy that
//! meets the primary's write ends the call cleanly; the call settles to one
//! CDR.
//!
//! Beyond the failover sweep: a copy's relay crossing its live primary's writes under a one-way
//! stall.

use std::time::Duration;

use failover_harness::WorkerHealth;
use sip_message::generators::InDialogMethod;

use crate::call_terminate_on_backup::establish;
use crate::crossed_reinvite_round::{info_crossing_the_end, info_through_the_primary};
use crate::diverged_end::{accept_the_clean_end, answer_the_clean_end};
use crate::two_plane::{copy_serves, misread_behind_held_writes};

/// How long the replication between the two nodes takes to settle.
const SETTLE: Duration = Duration::from_millis(500);

#[tokio::test(start_paused = true)]
async fn a_relay_the_primary_never_read_and_the_primarys_own_end_the_call() {
    let mut est = establish("relay-the-primary-never-read").await;
    let (p_ord, b_ord) = (est.primary_ord.clone(), est.bak_ord.clone());
    misread_behind_held_writes(&mut est);
    est.fh.advance(Duration::from_millis(200)).await;
    let mut info = est.dialog.request(InDialogMethod::Info, None).await;
    est.bob.receive("INFO").await.respond(200, "OK").await;
    info.expect(200).await;
    assert!(copy_serves(&est), "the copy relays the INFO");
    est.fh.resume(&p_ord, &b_ord);
    est.proxy.set_health(&p_ord, WorkerHealth::Alive);
    accept_the_clean_end(&mut est);
    info_crossing_the_end(&est.alice, &mut est.bob_dialog).await;
    est.fh.resume(&b_ord, &p_ord);
    answer_the_clean_end(&mut est).await;
    est.fh.tear_down().await;
}

/// The same, the callee holding the caller's INFO through the clean end. The
/// copy keeps its relay through the end and answers it as its own teardown
/// does once the callee's dialog ended under its BYE: `487` to the caller
/// (RFC 3261 §15.1.2), whatever the callee then answers. The primary sends
/// the caller's 200 to the callee's INFO once the copy acknowledged its write
/// (ADR-0055 §3), ahead of the clean end's BYE the copy sends on meeting it.
#[tokio::test(start_paused = true)]
async fn a_relay_the_copy_holds_through_the_end_draws_its_final() {
    let mut est = establish("relay-held-through-the-end").await;
    let (p_ord, b_ord) = (est.primary_ord.clone(), est.bak_ord.clone());
    misread_behind_held_writes(&mut est);
    est.fh.advance(Duration::from_millis(200)).await;
    let mut info = est.dialog.request(InDialogMethod::Info, None).await;
    let mut info_at_bob = est.bob.receive("INFO").await;
    assert!(copy_serves(&est), "the copy relays the INFO");
    est.fh.resume(&p_ord, &b_ord);
    est.proxy.set_health(&p_ord, WorkerHealth::Alive);
    accept_the_clean_end(&mut est);
    let mut crossing = est.bob_dialog.request(InDialogMethod::Info, None).await;
    est.alice.receive_tolerating("INFO", &["BYE"]).await.respond(200, "OK").await;
    crossing.expect(200).await;
    est.bob.receive("BYE").await.respond(200, "OK").await;
    info.expect_tolerating(487, &["BYE"]).await;
    info_at_bob.respond(487, "Request Terminated").await;
    est.fh.resume(&b_ord, &p_ord);
    answer_the_clean_end(&mut est).await;
    est.fh.tear_down().await;
}

/// The primary relays the caller's UPDATE, which both nodes read, so the
/// copy's body holds the primary's relay. The replication is held both ways
/// while the copy takes over the callee's INFO and relays it, then the
/// copy's writes alone stay held, and the callee's 200 to the UPDATE reaches
/// the primary, which closes the relay: each copy wrote what the other never
/// read, so the copy ends the call on the primary's write. A relay the copy
/// holds only as the primary's, its final gone to the primary, is no record
/// of the copy's to answer.
#[tokio::test(start_paused = true)]
async fn a_relay_the_primary_made_and_closed_is_no_record_of_the_copys() {
    let mut est = establish("relay-closed-at-the-primary").await;
    let (p_ord, b_ord) = (est.primary_ord.clone(), est.bak_ord.clone());
    let mut update = est.dialog.request(InDialogMethod::Update, None).await;
    let mut update_at_bob = est.bob.receive("UPDATE").await;
    est.fh.advance(SETTLE).await;
    misread_behind_held_writes(&mut est);
    est.fh.advance(Duration::from_millis(200)).await;
    info_through_the_primary(&est.alice, &mut est.bob_dialog).await;
    assert!(copy_serves(&est), "the copy relays the callee's INFO");
    est.fh.resume(&p_ord, &b_ord);
    est.proxy.set_health(&p_ord, WorkerHealth::Alive);
    accept_the_clean_end(&mut est);
    update_at_bob.respond(200, "OK").await;
    update.expect_tolerating(200, &["BYE"]).await;
    est.fh.resume(&b_ord, &p_ord);
    answer_the_clean_end(&mut est).await;
    est.fh.tear_down().await;
}

/// **A copy the primary's ending contains never hands the primary an active
/// body back.** The replication is held both ways: the copy relays the
/// callee's INFO, the caller holding her answer, while the primary relays the
/// caller's INFO whole. The copy's writes reach the primary first: the two
/// diverged, and the primary ends the call, the callee holding its answer to
/// the BYE. The copy's stream then reconnects past the idle bound and reads
/// the primary's ending alone, which contains the copy but lacks the copy's
/// relay: the copy ends the call over that ending, its teardown keeping the
/// relay open, a meeting no divergence. When the caller refuses the INFO and
/// the copy relays her final, the write that reaches the primary is still the
/// ending (ADR-0055 §7: a vector is never taken without the body it counts).
#[tokio::test(start_paused = true)]
async fn a_copy_the_primarys_ending_contains_never_hands_back_an_active_call() {
    let mut est = establish("relay-across-the-primarys-ending").await;
    let (p_ord, b_ord) = (est.primary_ord.clone(), est.bak_ord.clone());
    misread_behind_held_writes(&mut est);
    est.fh.advance(Duration::from_millis(200)).await;
    let mut info = est.bob_dialog.request(InDialogMethod::Info, None).await;
    let mut info_at_alice = est.alice.receive("INFO").await;
    assert!(copy_serves(&est), "the copy relays the callee's INFO");
    est.proxy.set_health(&p_ord, WorkerHealth::Alive);
    let mut callers = est.dialog.request(InDialogMethod::Info, None).await;
    est.bob.receive("INFO").await.respond(200, "OK").await;
    callers.expect(200).await;

    accept_the_clean_end(&mut est);
    est.fh.resume(&b_ord, &p_ord);
    let mut bye_at_bob = est.bob.receive("BYE").await;
    est.alice.receive("BYE").await.respond(200, "OK").await;
    est.fh.advance(Duration::from_secs(17)).await;
    est.fh.resume(&p_ord, &b_ord);
    est.fh.advance(Duration::from_secs(3)).await;

    info_at_alice.respond(487, "Request Terminated").await;
    info.expect_tolerating(487, &["BYE"]).await;
    est.fh.advance(SETTLE).await;
    let primary = if p_ord == "b1" { &est.w_b1 } else { &est.w_b2 };
    let state = primary.live_call(&est.call_ref).map(|c| c.state);
    assert_ne!(state, Some(call::CallModelState::Active), "the primary's ending stands");
    bye_at_bob.respond(200, "OK").await;
    answer_the_clean_end(&mut est).await;
    let copy = if p_ord == "b1" { &est.w_b2 } else { &est.w_b1 };
    assert_eq!(
        copy.metrics().repl_copies_diverged_total(),
        0,
        "the copy's meeting is no divergence"
    );
    est.fh.tear_down().await;
}
