//! The SDP origin this stack owns states each leg's home (RFC 4566 §5.2,
//! ADR-0077 §2): with no relay anchoring the call, the `o=` address of a
//! description leaving on a leg is the host of that leg's Contact, so bob's
//! offer names the south home and alice's answer the north one.

use b2bua::config::{LegOrigin, OwnedOrigin};
use b2bua_harness::HomeRoutes;
use scenario_harness::callflow::{ANSWER_SDP, OFFER_SDP};

use super::{ip_of, TwoHomes, HOME_NORTH, HOME_SOUTH, NORTH, SOUTH};

/// The address field of the `o=` line of the description `body`.
fn origin_address(body: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(body);
    let origin = text.lines().find_map(|line| line.strip_prefix("o="))?;
    origin.split_whitespace().last().map(str::to_string)
}

#[tokio::test(start_paused = true)]
async fn an_owned_origin_states_the_home_of_the_leg_it_leaves_on() {
    let owned = |sut: b2bua_harness::B2buaSutBuilder| {
        sut.tune(|c| c.leg_origin = LegOrigin::Owned(OwnedOrigin::default()))
    };
    let routes = |p: &super::Parties| HomeRoutes::new(NORTH).route(NORTH, p.bob, SOUTH);
    let run = TwoHomes::start_with("two-homes-owned-origin", routes, owned).await;
    let (alice, bob) = (&run.alice, &run.bob);
    let mut call = alice.invite(bob).with_sdp(OFFER_SDP).through(run.sut.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    let offer = origin_address(uas.request().body());
    assert_eq!(offer, Some(ip_of(HOME_SOUTH)), "bob's offer states the south home");
    uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    let answered = call.expect(200).await;
    let answer = origin_address(answered.body());
    assert_eq!(answer, Some(ip_of(HOME_NORTH)), "alice's answer states the north home");
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    run.finish().await;
}
