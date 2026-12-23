//! **A hop reported dead that answers after all, the call's primary lost
//! meanwhile.** Past its Timer B the INVITE is held 64·T1 more, sent no more:
//! a late provisional draws the CANCEL held for it (RFC 3261 §9.1), a late 2xx
//! its ACK and a BYE (§13.2.2.4). The hop sees the same from the worker that
//! took the call as from the one that dialled it. Two workers whose clocks
//! differ read one Timer B.
//!
//! Beyond the failover sweep: a rerouted call whose dead first hop answers late.

use std::time::Duration;

use failover_harness::FailoverHarness;

use crate::dead_hop_leg_taken_over::{Rerouted, PAST_TIMER_B};
use crate::inflight_resend::REPLICATE;

/// Inside the hold that follows the dead hop's Timer B, from its INVITE's send.
const INSIDE_THE_HOLD: Duration = Duration::from_secs(48);

/// Inside Timer B, from the INVITE's send.
const INSIDE_TIMER_B: Duration = Duration::from_secs(20);

/// How far b1's clock runs ahead of b2's: enough to move either instant over
/// Timer B.
const B1_AHEAD_MS: i64 = 20_000;

/// The dead hop rings: the CANCEL held for it leaves, and its 487 is ACKed.
async fn rings_and_is_cancelled(call: &mut Rerouted) {
    let dials = call.dials_of_the_dead_hop();
    call.at_the_dead_hop.respond(180, "Ringing").await;
    call.bob.receive_absorbing("CANCEL", &["INVITE"]).await.respond(200, "OK").await;
    call.at_the_dead_hop.respond(487, "Request Terminated").await;
    call.bob.receive_absorbing("ACK", &["INVITE"]).await;
    call.fh.advance(REPLICATE).await;
    assert_eq!(call.dials_of_the_dead_hop(), dials, "the ended INVITE is not sent again");
}

#[tokio::test(start_paused = true)]
async fn a_dead_hop_ringing_past_timer_b_is_cancelled_by_the_survivor() {
    let name = "dead-hop-rings-at-the-survivor";
    let mut call = Rerouted::answered_by_carol(name).await;
    call.advance_past_the_dial(PAST_TIMER_B).await;
    call.kill_the_primary().await;
    call.advance_past_the_dial(INSIDE_THE_HOLD).await;
    rings_and_is_cancelled(&mut call).await;
    call.hang_up(name).await;
}

#[tokio::test(start_paused = true)]
async fn a_dead_hop_ringing_past_timer_b_is_cancelled_by_the_returned_primary() {
    let name = "dead-hop-rings-at-the-returned-primary";
    let mut call = Rerouted::answered_by_carol(name).await;
    call.advance_past_the_dial(PAST_TIMER_B).await;
    call.primary_restarts_before_any_verdict().await;
    call.advance_past_the_dial(INSIDE_THE_HOLD).await;
    rings_and_is_cancelled(&mut call).await;
    call.hang_up(name).await;
}

/// The survivor's INVITE, sent once more inside Timer B, ends there with
/// nothing reported, as the primary's would (ADR-0044): the leg still takes
/// the hop's late 2xx.
#[tokio::test(start_paused = true)]
async fn a_dead_hop_answering_past_timer_b_is_acked_and_released_by_the_survivor() {
    let name = "dead-hop-answers-at-the-survivor";
    let mut call = Rerouted::answered_by_carol(name).await;
    call.kill_the_primary().await;
    call.advance_past_the_dial(PAST_TIMER_B).await;
    call.at_the_dead_hop.respond(200, "OK").with_sdp(crate::dead_hop_leg_taken_over::ANSWER).await;
    call.bob.receive_absorbing("ACK", &["INVITE"]).await;
    call.bob.receive_absorbing("BYE", &["INVITE"]).await.respond(200, "OK").await;
    call.hang_up(name).await;
}

/// A rerouted call between two workers whose clocks differ.
async fn rerouted_on_skewed_clocks(name: &str) -> Rerouted {
    let fh = FailoverHarness::new(name, &["b1", "b2"]);
    Rerouted::answered_by_carol_on(fh.with_worker_clock_offset("b1", B1_AHEAD_MS)).await
}

#[tokio::test(start_paused = true)]
async fn an_invite_inside_its_timer_b_is_sent_again_whatever_the_clocks() {
    let name = "dead-hop-inside-timer-b-skewed";
    let mut call = rerouted_on_skewed_clocks(name).await;
    call.advance_past_the_dial(INSIDE_TIMER_B).await;
    let dials = call.dials_of_the_dead_hop();
    call.kill_the_primary().await;
    assert_eq!(call.dials_of_the_dead_hop(), dials + 1, "the INVITE in flight is sent once more");
    call.hang_up(name).await;
}

#[tokio::test(start_paused = true)]
async fn an_invite_past_its_timer_b_is_not_sent_again_whatever_the_clocks() {
    let name = "dead-hop-past-timer-b-skewed";
    let mut call = rerouted_on_skewed_clocks(name).await;
    call.advance_past_the_dial(PAST_TIMER_B).await;
    let dials = call.dials_of_the_dead_hop();
    call.kill_the_primary().await;
    call.fh.advance(REPLICATE).await;
    assert_eq!(call.dials_of_the_dead_hop(), dials, "the ended INVITE is not sent again");
    call.hang_up(name).await;
}
