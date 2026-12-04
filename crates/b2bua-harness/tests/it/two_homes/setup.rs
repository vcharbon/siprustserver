//! How a call across two homes ends before or apart from its parties' own
//! hang-up: a CANCEL before the answer, a 2xx crossing that CANCEL, a
//! re-route after a 503, the call's maximum duration. Each message the node
//! sends on a leg leaves from that leg's home.

use std::time::Duration;

use b2bua_harness::HomeRoutes;
use scenario_harness::callflow::{ANSWER_SDP, OFFER_SDP};

use super::{via_at, TwoHomes, HOME_NORTH, HOME_SOUTH, NORTH, SOUTH};

#[tokio::test(start_paused = true)]
async fn a_cancel_before_the_answer_reaches_the_dialled_leg_on_its_home() {
    let run =
        TwoHomes::start("two-homes-cancel", |p| HomeRoutes::new(NORTH).route(NORTH, p.bob, SOUTH))
            .await;
    let (alice, bob) = (&run.alice, &run.bob);
    let mut call = alice.invite(bob).with_sdp(OFFER_SDP).through(run.sut.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    let mut cancel = call.cancel().await;
    cancel.expect(200).await;
    let mut at_bob = bob.receive("CANCEL").await;
    assert_eq!(via_at(at_bob.request().top_via()), HOME_SOUTH, "the CANCEL at bob");
    at_bob.respond(200, "OK").await;
    uas.respond(487, "Request Terminated").await;
    let ack = bob.receive("ACK").await;
    assert_eq!(via_at(ack.request().top_via()), HOME_SOUTH, "the 487's ACK at bob");
    call.expect(487).await;
    run.finish().await;
}

/// The layer holds the answers to the caller's CANCEL until the turn that
/// takes it releases them, on the home her INVITE arrived on: a caller of
/// the second home gets her 200 and 487 from it.
#[tokio::test(start_paused = true)]
async fn a_cancel_of_a_caller_on_the_second_home_is_answered_from_it() {
    let run = TwoHomes::start("two-homes-cancel-on-the-second", |p| {
        HomeRoutes::new(NORTH).route(SOUTH, p.alice, NORTH)
    })
    .await;
    let (alice, bob) = (&run.alice, &run.bob);
    let through = run.sut.home_addr(SOUTH);
    let mut call = bob.invite(alice).with_sdp(OFFER_SDP).through(through).send().await;
    let mut uas = alice.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    let mut cancel = call.cancel().await;
    cancel.expect(200).await;
    let mut at_alice = alice.receive("CANCEL").await;
    assert_eq!(via_at(at_alice.request().top_via()), HOME_NORTH, "the CANCEL at alice");
    at_alice.respond(200, "OK").await;
    uas.respond(487, "Request Terminated").await;
    alice.receive("ACK").await;
    call.expect(487).await;
    run.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_2xx_crossing_the_cancel_is_acked_and_ended_from_the_dialled_legs_home() {
    let run = TwoHomes::start("two-homes-2xx-crossing-cancel", |p| {
        HomeRoutes::new(NORTH).route(NORTH, p.bob, SOUTH)
    })
    .await;
    let (alice, bob) = (&run.alice, &run.bob);
    let mut call = alice.invite(bob).with_sdp(OFFER_SDP).through(run.sut.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    let mut cancel = call.cancel().await;
    uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    cancel.expect(200).await;
    call.expect(487).await;
    let ack = bob.receive("ACK").await;
    assert_eq!(via_at(ack.request().top_via()), HOME_SOUTH, "the crossing 2xx's ACK at bob");
    let mut bye = bob.receive("BYE").await;
    assert_eq!(via_at(bye.request().top_via()), HOME_SOUTH, "the crossing 2xx's BYE at bob");
    bye.respond(200, "OK").await;
    run.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_route_after_a_503_dials_its_next_destination_on_the_home_it_names() {
    let run = TwoHomes::start("two-homes-reroute", |p| {
        HomeRoutes::new(NORTH).route(NORTH, p.bob, SOUTH).route(NORTH, p.carol, SOUTH)
    })
    .await;
    let (alice, bob, carol) = (&run.alice, &run.bob, &run.carol);
    let mut call = alice.invite(bob).with_sdp(OFFER_SDP).through(run.sut.addr).send().await;
    let mut refused = bob.receive("INVITE").await;
    refused.respond(503, "Service Unavailable").await;
    let ack = bob.receive("ACK").await;
    assert_eq!(via_at(ack.request().top_via()), HOME_SOUTH, "the 503's ACK at bob");
    let mut uas = carol.receive("INVITE").await;
    assert_eq!(via_at(uas.request().top_via()), HOME_SOUTH, "the next route's INVITE at carol");
    uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    carol.receive("ACK").await;
    let mut bye = dialog.bye().await;
    carol.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    run.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_call_past_its_maximum_duration_is_ended_on_each_legs_home() {
    let run = TwoHomes::start_with(
        "two-homes-max-duration",
        |p| HomeRoutes::new(NORTH).route(NORTH, p.bob, SOUTH).max_duration_ms(60_000),
        |sut| sut.tune(|c| c.keepalive_interval_sec = 3_600),
    )
    .await;
    let (alice, bob) = (&run.alice, &run.bob);
    let mut call = alice.invite(bob).with_sdp(OFFER_SDP).through(run.sut.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    call.expect(200).await;
    let _dialog = call.ack().await;
    bob.receive("ACK").await;
    run.h.advance(Duration::from_secs(60)).await;
    let mut at_alice = alice.receive("BYE").await;
    assert_eq!(via_at(at_alice.request().top_via()), HOME_NORTH, "the node's BYE at alice");
    at_alice.respond(200, "OK").await;
    let mut at_bob = bob.receive("BYE").await;
    assert_eq!(via_at(at_bob.request().top_via()), HOME_SOUTH, "the node's BYE at bob");
    at_bob.respond(200, "OK").await;
    run.finish().await;
}
