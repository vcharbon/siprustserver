//! A CANCEL of a re-INVITE across two homes (RFC 3261 §9, ADR-0065): the
//! layer holds the 200 to bob's CANCEL and the 487 it would answer until the
//! turn that relays the CANCEL to alice releases them, on the home bob's
//! re-INVITE arrived on, the south one. The 200 reaches bob as the CANCEL
//! reaches alice, not at the layer's bound.

use std::time::Duration;

use b2bua_harness::HomeRoutes;
use scenario_harness::callflow::{ANSWER_SDP, OFFER_SDP};
use tokio::time::Instant;

use super::{via_at, TwoHomes, HOME_NORTH, NORTH, SOUTH};

const REOFFER: &str = "v=0\r\no=bob 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30001 RTP/AVP 0\r\n";

/// The longest bob waits for the 200 to his CANCEL: its round trip of two
/// 100 ms hops, the turn releasing it as the CANCEL arrives, below the
/// 200 ms more of the §17.2.1 bound the layer would hold it to unreleased.
const RELEASED_WITHIN: Duration = Duration::from_millis(300);

/// bob, on the south home, re-INVITEs alice and CANCELs it before her
/// final: his 200 comes at once from the south home, alice's CANCEL from the
/// north one, and her 487 answers his re-INVITE; the call stays up.
#[tokio::test(start_paused = true)]
async fn a_cancel_of_a_south_reinvite_is_released_on_the_south_home() {
    let run = TwoHomes::start("two-homes-reinvite-cancel", |p| {
        HomeRoutes::new(NORTH).route(NORTH, p.bob, SOUTH)
    })
    .await;
    let (alice, bob) = (&run.alice, &run.bob);
    let mut call = alice.invite(bob).with_sdp(OFFER_SDP).through(run.sut.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bob_dialog = uas.dialog();

    let mut reinvite = bob_dialog.reinvite(Some(REOFFER)).await;
    let mut at_alice = alice.receive("INVITE").await;
    let cancelled = Instant::now();
    let mut cancel = reinvite.cancel().await;
    cancel.expect(200).await;
    assert!(
        cancelled.elapsed() < RELEASED_WITHIN,
        "released by the turn: {:?}",
        cancelled.elapsed()
    );

    at_alice.respond(100, "Trying").await;
    let mut alice_cancel = alice.receive("CANCEL").await;
    assert_eq!(via_at(alice_cancel.request().top_via()), HOME_NORTH, "the CANCEL at alice");
    alice_cancel.respond(200, "OK").await;
    at_alice.respond(487, "Request Terminated").await;
    alice.receive("ACK").await;
    reinvite.expect(487).await;
    assert_eq!(run.sut.active_calls(), 1, "a re-INVITE's CANCEL keeps the call");

    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    run.finish().await;
}
