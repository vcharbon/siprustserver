//! **What reaches a returned primary while its backup ends the call is
//! served.** The primary restarts at its address and reads the call from its
//! partition; a party ends the call through the backup. The proxy then reads
//! the primary alive and routes it what the callee had already sent. The
//! primary takes the backup's ending copy whole (ADR-0055 §7) and ends the
//! call from it: a 200 to the INVITE that crossed the CANCEL is ACKed and
//! BYEd (RFC 3261 §9.1, §15), a 487 ends the call at once, and a BYE that
//! crossed the caller's draws its final.
//!
//! ```text
//!   P departs · S takes the calls over · P is back, its calls parked
//!   bob ─200 INVITE─▶ (on its way) · alice ─CANCEL─▶ S ─CANCEL─▶ bob
//!   S's ending copy ─▶ P · the proxy reads P alive
//!   the 200 ─▶ P ─ACK, BYE─▶ bob
//! ```
//!
//! Timing axes: the end [`WRITTEN`] after the restart, each replication link
//! 20 ms long; how long what the callee sends is on its way: [`UNREAD`], his
//! message ahead of the backup's ending at the primary, or [`READ`], behind
//! it. The primary's own endpoint reads ready past every assertion on the
//! callee.
//!
//! Beyond the failover sweep: a restart at the same address whose readiness
//! the proxy and the node read apart.

use std::time::Duration;

use failover_harness::WorkerHealth;

use crate::event_ahead_of_the_meeting::{ends, passes, restarts, RING, WRITTEN};
use crate::ringing_call_taken_over_on_departure::{
    depart, place_ringing_for, Callee, Placed, ANSWER,
};

/// The callee's message reaches the primary ahead of the backup's ending, and
/// its turn commits behind it.
const UNREAD: Duration = Duration::from_millis(30);
/// The primary read the backup's ending before the callee's message.
const READ: Duration = Duration::from_millis(100);
/// Longer than the callee's message and the teardown it draws take, shorter
/// than his first retransmission (RFC 3261 §13.3.1.4, §17.1.2.2).
const AT_ONCE: Duration = Duration::from_millis(400);

/// Both calls taken over by the backup, and the primary back, [`WRITTEN`] ago.
async fn returned(name: &str) -> Placed {
    let mut p = place_ringing_for(name, Callee::Ringing, RING).await;
    depart(&mut p).await;
    restarts(&mut p).await;
    passes(WRITTEN).await;
    p
}

/// What the callee sends from now on is on its way for `transit`.
fn far_callee(p: &mut Placed, transit: Duration) {
    p.fh.slow_signalling("bob", p.bob.addr(), transit);
}

/// The caller gives up through the backup and hears her 487; the proxy then
/// reads the primary alive.
async fn gives_up(p: &mut Placed) {
    p.ringing.cancel().await.expect(200).await;
    p.ringing.expect(487).await;
    p.proxy.set_health("b1", WorkerHealth::Alive);
}

/// The callee picks up as the caller gives up, his 200 on its way for
/// `transit`: his dialog is ACKed and BYEd on that one 200.
async fn picked_up(name: &str, transit: Duration) {
    let mut p = returned(name).await;
    far_callee(&mut p, transit);
    p.at_bob.respond(200, "OK").with_sdp(ANSWER).await;
    gives_up(&mut p).await;
    p.bob.receive_tolerating("CANCEL", &["OPTIONS"]).await.respond(200, "OK").await;
    passes(AT_ONCE).await;
    p.bob.receive_tolerating("ACK", &["OPTIONS"]).await;
    p.bob.receive_tolerating("BYE", &["OPTIONS"]).await.respond(200, "OK").await;
    over(p).await;
}

/// The callee stops ringing on the CANCEL, his 487 on its way for `transit`.
async fn stopped_ringing(name: &str, transit: Duration) {
    let mut p = returned(name).await;
    far_callee(&mut p, transit);
    gives_up(&mut p).await;
    p.bob.receive_tolerating("CANCEL", &["OPTIONS"]).await.respond(200, "OK").await;
    p.at_bob.respond(487, "Request Terminated").await;
    p.bob.receive_tolerating("ACK", &["OPTIONS"]).await;
    over(p).await;
}

/// Both parties hang up at once, the caller's BYE through the backup and the
/// callee's, on its way for `transit`, through the primary: his draws its
/// final.
async fn hung_up_by_both(name: &str, transit: Duration) {
    let mut p = returned(name).await;
    p.at_bob.respond(200, "OK").with_sdp(ANSWER).await;
    p.ringing.expect(200).await;
    let mut caller = p.ringing.ack().await;
    p.bob.receive_tolerating("ACK", &["OPTIONS"]).await;
    let mut callee = p.at_bob.dialog();
    passes(AT_ONCE).await;
    far_callee(&mut p, transit);
    let mut bye = callee.bye().await;
    caller.bye().await.expect_tolerating(200, &["OPTIONS"]).await;
    p.proxy.set_health("b1", WorkerHealth::Alive);
    p.bob.receive_tolerating("BYE", &["OPTIONS"]).await.respond(200, "OK").await;
    passes(AT_ONCE).await;
    bye.expect_tolerating(200, &["OPTIONS"]).await;
    over(p).await;
}

/// The ringing call is over: neither owner holds it once the primary's own
/// endpoint reads ready, and the cell ends.
async fn over(mut p: Placed) {
    passes(AT_ONCE).await;
    p.fh.flap_ready("b1");
    passes(AT_ONCE).await;
    assert!(!p.w_b2.serves(&p.ringing_ref), "the backup let the call go");
    assert!(!p.w_b1.serves(&p.ringing_ref), "the primary discharged the call");
    p.fh.restore_signalling("bob", p.bob.addr());
    ends(p, Vec::new()).await;
}

#[tokio::test(start_paused = true)]
async fn a_200_behind_the_backups_ending_is_acked_and_byed() {
    picked_up("200-behind-the-ending", READ).await;
}

#[tokio::test(start_paused = true)]
async fn a_200_crossing_the_backups_ending_is_acked_and_byed() {
    picked_up("200-crossing-the-ending", UNREAD).await;
}

#[tokio::test(start_paused = true)]
async fn a_487_behind_the_backups_ending_ends_the_call() {
    stopped_ringing("487-behind-the-ending", READ).await;
}

#[tokio::test(start_paused = true)]
async fn a_487_crossing_the_backups_ending_ends_the_call() {
    stopped_ringing("487-crossing-the-ending", UNREAD).await;
}

#[tokio::test(start_paused = true)]
async fn a_bye_behind_the_backups_ending_draws_its_final() {
    hung_up_by_both("bye-behind-the-ending", READ).await;
}

#[tokio::test(start_paused = true)]
async fn a_bye_crossing_the_backups_ending_draws_its_final() {
    hung_up_by_both("bye-crossing-the-ending", UNREAD).await;
}
