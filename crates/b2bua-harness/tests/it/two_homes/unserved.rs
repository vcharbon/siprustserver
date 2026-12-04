//! A node whose configuration states a home it was spawned without: a route
//! onto that home dials no leg from any other, the attempt fails at once as a
//! dead hop's, and the caller is answered.

use std::time::Duration;

use b2bua::config::Home;
use b2bua_harness::home_leaks::HomeLeaks;
use b2bua_harness::{settle_until, B2buaSut, HomeRoutes};
use scenario_harness::callflow::OFFER_SDP;
use scenario_harness::Harness;

use super::{home, HOME_NORTH, HOME_SOUTH, NORTH, SOUTH};

#[tokio::test(start_paused = true)]
async fn a_leg_on_a_home_the_node_does_not_serve_never_leaves_from_another() {
    let h = Harness::new("two-homes-unserved");
    let alice = h.agent("alice", "192.0.2.1:5060").await;
    let bob = h.agent("bob", "198.51.100.1:5060").await;
    let routes = HomeRoutes::new(NORTH).route(NORTH, bob.addr(), SOUTH);
    let south = home(HOME_SOUTH);
    let sut = B2buaSut::route_by_home(routes)
        .tune(move |c| {
            let (ip, port) = (south.ip().to_string(), south.port());
            c.homes.push(Home { name: SOUTH.into(), ip, port });
        })
        .start(&h, "b2bua", HOME_NORTH)
        .await;
    let mut call = alice.invite(&bob).with_sdp(OFFER_SDP).through(sut.addr).send().await;
    call.expect(480).await;
    assert_eq!(
        sut.metrics().outbound_unsent_of("unserved_home", "request"),
        2,
        "the INVITE and the CANCEL that abandons its leg are counted unsent"
    );
    h.advance(Duration::from_secs(33)).await;
    assert!(bob.take_queued().await.is_none(), "nothing reaches bob");
    settle_until(|| sut.is_reaped()).await;
    sut.assert_fully_reaped();
    let leaks = HomeLeaks::new().network(NORTH, home(HOME_NORTH), &[alice.addr()]).network(
        SOUTH,
        south,
        &[bob.addr()],
    );
    leaks.assert_clean(&h.snapshot_report());
    h.finish().await;
}
