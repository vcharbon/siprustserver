//! A call in on the north home and out on the south one: each leg states its
//! own home in its Via and Contact, and each of its messages leaves from it.

use b2bua_harness::{stated, stated_by_response, HomeRoutes};
use scenario_harness::callflow::{ANSWER_SDP, OFFER_SDP};

use super::{via_at, TwoHomes, HOME_NORTH, HOME_SOUTH, NORTH, SOUTH};

#[tokio::test(start_paused = true)]
async fn a_call_from_the_north_to_the_south_lives_on_each_legs_home() {
    let run = TwoHomes::start("two-homes-north-to-south", |_, bob| {
        HomeRoutes::new(NORTH).route(NORTH, bob, SOUTH)
    })
    .await;
    let (alice, bob) = (&run.alice, &run.bob);
    let mut call = alice.invite(bob).with_sdp(OFFER_SDP).through(run.sut.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    let invite = uas.request().clone();
    assert_eq!(via_at(invite.top_via()), HOME_SOUTH, "the dialled leg's Via");
    let contact = stated(&invite, "Contact").expect("the dialled leg's Contact");
    assert!(contact.contains(&format!("@{HOME_SOUTH};")), "the dialled leg's Contact: {contact}");
    uas.respond(180, "Ringing").await;
    let ringing = call.expect(180).await;
    let contact = stated_by_response(&ringing, "Contact").expect("the caller's leg's Contact");
    assert!(contact.contains(&format!("@{HOME_NORTH};")), "the caller's leg's Contact: {contact}");
    uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    let ack = bob.receive("ACK").await;
    assert_eq!(via_at(ack.request().top_via()), HOME_SOUTH, "the relayed ACK's Via");
    let mut bye = dialog.bye().await;
    let mut relayed = bob.receive("BYE").await;
    assert_eq!(via_at(relayed.request().top_via()), HOME_SOUTH, "the relayed BYE's Via");
    relayed.respond(200, "OK").await;
    bye.expect(200).await;
    run.finish().await;
}
