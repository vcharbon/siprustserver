//! Which home a call's legs live on: a call in on the second home and out on
//! the first, a call in and out on one home of the two, an out-of-dialog
//! OPTIONS answered from the home it reached, and a route naming a home the
//! node does not serve.

use std::time::Duration;

use super::{ANSWER_SDP, OFFER_SDP};
use b2bua_harness::{stated, stated_by_response, HomeRoutes};
use scenario_harness::Agent;
use sip_message::generators::OutOfDialogMethod;

use super::{home, via_at, TwoHomes, HOME_NORTH, HOME_SOUTH, NORTH, SOUTH};

/// `caller` calls `callee` through the node's home at `through`, the dialled
/// leg's Via and Contact naming `dialled_at` and the caller's Contact
/// `caller_at`, and hangs up.
async fn call(
    caller: &Agent,
    callee: &Agent,
    through: &str,
    (caller_at, dialled_at): (&str, &str),
) {
    let mut call = caller.invite(callee).with_sdp(OFFER_SDP).through(home(through)).send().await;
    let mut uas = callee.receive("INVITE").await;
    assert_eq!(via_at(uas.request().top_via()), dialled_at, "the dialled leg's Via");
    let contact = stated(uas.request(), "Contact").expect("the dialled leg's Contact");
    assert!(contact.contains(&format!("@{dialled_at};")), "the dialled leg's Contact: {contact}");
    uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    let ok = call.expect(200).await;
    let contact = stated_by_response(&ok, "Contact").expect("the caller's leg's Contact");
    assert!(contact.contains(&format!("@{caller_at};")), "the caller's leg's Contact: {contact}");
    let mut dialog = call.ack().await;
    callee.receive("ACK").await;
    let mut bye = dialog.bye().await;
    let mut relayed = callee.receive("BYE").await;
    assert_eq!(via_at(relayed.request().top_via()), dialled_at, "the relayed BYE's Via");
    relayed.respond(200, "OK").await;
    bye.expect(200).await;
}

#[tokio::test(start_paused = true)]
async fn a_call_from_the_south_to_the_north_lives_on_each_legs_home() {
    let run = TwoHomes::start("two-homes-south-to-north", |p| {
        HomeRoutes::new(NORTH).route(SOUTH, p.alice, NORTH)
    })
    .await;
    call(&run.bob, &run.alice, HOME_SOUTH, (HOME_SOUTH, HOME_NORTH)).await;
    run.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_call_in_and_out_on_the_second_home_lives_on_it_alone() {
    let run = TwoHomes::start("two-homes-south-alone", |p| {
        HomeRoutes::new(NORTH).route(SOUTH, p.bob, SOUTH)
    })
    .await;
    call(&run.carol, &run.bob, HOME_SOUTH, (HOME_SOUTH, HOME_SOUTH)).await;
    run.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_call_in_and_out_on_the_first_home_lives_on_it_alone() {
    let run = TwoHomes::start("two-homes-north-alone", |p| {
        HomeRoutes::new(NORTH).route(NORTH, p.dave, NORTH)
    })
    .await;
    call(&run.alice, &run.dave, HOME_NORTH, (HOME_NORTH, HOME_NORTH)).await;
    run.finish().await;
}

#[tokio::test(start_paused = true)]
async fn an_options_on_the_second_home_is_answered_from_it() {
    let run = TwoHomes::start("two-homes-options", |_| HomeRoutes::new(NORTH)).await;
    let through = run.sut.home_addr(SOUTH);
    let mut options =
        run.bob.request(OutOfDialogMethod::Options, &run.carol).through(through).send().await;
    options.expect(200).await;
    run.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_route_naming_a_home_the_node_does_not_serve_dials_no_leg() {
    let run = TwoHomes::start("two-homes-unknown-home", |p| {
        HomeRoutes::new(NORTH).route(NORTH, p.bob, "west")
    })
    .await;
    let (alice, bob) = (&run.alice, &run.bob);
    let mut call = alice.invite(bob).with_sdp(OFFER_SDP).through(run.sut.addr).send().await;
    call.expect(503).await;
    run.h.advance(Duration::from_secs(1)).await;
    assert!(bob.take_queued().await.is_none(), "no INVITE reaches bob");
    let invites = run.h.snapshot_report().entries();
    let dialled = invites.iter().filter(|e| e.opens_with("INVITE") && e.to != run.sut.addr);
    assert_eq!(dialled.count(), 0, "no INVITE leaves on any home");
    run.finish().await;
}

/// The failure consult after bob's 503 re-routes the call onto a home no
/// home of the node bears: no leg is dialled, and alice takes bob's 503.
#[tokio::test(start_paused = true)]
async fn a_reroute_naming_a_home_the_node_does_not_serve_dials_no_leg() {
    let run = TwoHomes::start("two-homes-unknown-home-reroute", |p| {
        HomeRoutes::new(NORTH).route(NORTH, p.bob, SOUTH).route(NORTH, p.carol, "west")
    })
    .await;
    let (alice, bob, carol) = (&run.alice, &run.bob, &run.carol);
    let mut call = alice.invite(bob).with_sdp(OFFER_SDP).through(run.sut.addr).send().await;
    bob.receive("INVITE").await.respond(503, "Service Unavailable").await;
    bob.receive("ACK").await;
    call.expect(503).await;
    run.h.advance(Duration::from_secs(1)).await;
    assert!(carol.take_queued().await.is_none(), "no INVITE reaches carol");
    let entries = run.h.snapshot_report().entries();
    let dialled = entries.iter().filter(|e| e.opens_with("INVITE") && e.to != run.sut.addr);
    assert_eq!(dialled.count(), 1, "bob's INVITE alone leaves");
    run.finish().await;
}
