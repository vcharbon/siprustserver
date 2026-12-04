//! A home configured in another spelling of its address: every message of a
//! leg on it states the one canonical text, here the IPv4 address of an
//! IPv4-mapped IPv6 spelling.

use super::{ANSWER_SDP, OFFER_SDP};
use b2bua_harness::{stated, stated_by_response, HomeRoutes};

use super::{via_at, TwoHomes, HOME_NORTH, HOME_SOUTH, NORTH, SOUTH};

#[tokio::test(start_paused = true)]
async fn a_home_read_from_its_mapped_spelling_states_its_ipv4_address() {
    let run = TwoHomes::start_with(
        "two-homes-spelling",
        |p| HomeRoutes::new(NORTH).route(NORTH, p.bob, SOUTH),
        |sut| {
            sut.tune(|config| {
                let south = config.homes.iter_mut().find(|home| home.name == SOUTH);
                let south = south.expect("the south home");
                south.ip = "::ffff:198.51.100.10".parse().expect("a home address");
            })
        },
    )
    .await;
    let (alice, bob) = (&run.alice, &run.bob);
    let mut call = alice.invite(bob).with_sdp(OFFER_SDP).through(run.sut.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    let invite = uas.request().clone();
    assert_eq!(via_at(invite.top_via()), HOME_SOUTH, "the dialled leg's Via");
    let contact = stated(&invite, "Contact").expect("the dialled leg's Contact");
    assert!(contact.contains(&format!("@{HOME_SOUTH};")), "the dialled leg's Contact: {contact}");
    uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    let answered = call.expect(200).await;
    let contact = stated_by_response(&answered, "Contact").expect("the caller's leg's Contact");
    assert!(contact.contains(&format!("@{HOME_NORTH};")), "the caller's leg's Contact: {contact}");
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
