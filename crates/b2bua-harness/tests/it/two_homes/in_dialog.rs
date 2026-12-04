//! In-dialog requests from each side of a call across two homes: a re-INVITE
//! with a new description, an INFO, and the BYE, each relayed with the Via of
//! the leg it goes out on and leaving from that leg's home; and the keepalive
//! the stack originates on each leg.

use std::time::Duration;

use b2bua_harness::{stated_by_response, HomeRoutes};
use scenario_harness::callflow::{ANSWER_SDP, OFFER_SDP};
use sip_message::generators::InDialogMethod;

use super::{via_at, TwoHomes, HOME_NORTH, HOME_SOUTH, NORTH, SOUTH};

const ALICE_REOFFER: &str = "v=0\r\no=alice 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10002 RTP/AVP 0\r\n";
const BOB_REANSWER: &str = "v=0\r\no=bob 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20002 RTP/AVP 0\r\n";
const BOB_REOFFER: &str = "v=0\r\no=bob 1 3 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20004 RTP/AVP 0\r\n";
/// The keepalive interval of the run that probes the legs.
const KEEPALIVE: Duration = Duration::from_secs(30);

const ALICE_REANSWER: &str ="v=0\r\no=alice 1 3 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10004 RTP/AVP 0\r\n";

#[tokio::test(start_paused = true)]
async fn requests_from_each_side_go_out_on_the_home_of_the_leg_they_reach() {
    let run = TwoHomes::start("two-homes-in-dialog", |p| {
        HomeRoutes::new(NORTH).route(NORTH, p.bob, SOUTH)
    })
    .await;
    let (alice, bob) = (&run.alice, &run.bob);
    let mut call = alice.invite(bob).with_sdp(OFFER_SDP).through(run.sut.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bob_dialog = uas.dialog();

    let mut reinvite = alice_dialog.reinvite(Some(ALICE_REOFFER)).await;
    let mut at_bob = bob.receive("INVITE").await;
    assert_eq!(via_at(at_bob.request().top_via()), HOME_SOUTH, "alice's re-INVITE at bob");
    at_bob.respond(200, "OK").with_sdp(BOB_REANSWER).await;
    let ok = reinvite.expect(200).await;
    let contact = stated_by_response(&ok, "Contact").expect("the re-INVITE 2xx's Contact");
    assert!(contact.contains(&format!("@{HOME_NORTH};")), "the caller's leg's Contact: {contact}");
    alice_dialog.ack(None).await;
    let ack = bob.receive("ACK").await;
    assert_eq!(via_at(ack.request().top_via()), HOME_SOUTH, "the re-INVITE's ACK at bob");

    let mut reinvite = bob_dialog.reinvite(Some(BOB_REOFFER)).await;
    let mut at_alice = alice.receive("INVITE").await;
    assert_eq!(via_at(at_alice.request().top_via()), HOME_NORTH, "bob's re-INVITE at alice");
    at_alice.respond(200, "OK").with_sdp(ALICE_REANSWER).await;
    let ok = reinvite.expect(200).await;
    let contact = stated_by_response(&ok, "Contact").expect("the re-INVITE 2xx's Contact");
    assert!(contact.contains(&format!("@{HOME_SOUTH};")), "the dialled leg's Contact: {contact}");
    bob_dialog.ack(None).await;
    let ack = alice.receive("ACK").await;
    assert_eq!(via_at(ack.request().top_via()), HOME_NORTH, "the re-INVITE's ACK at alice");

    let mut info = alice_dialog.request(InDialogMethod::Info, None).await;
    let mut at_bob = bob.receive("INFO").await;
    assert_eq!(via_at(at_bob.request().top_via()), HOME_SOUTH, "alice's INFO at bob");
    at_bob.respond(200, "OK").await;
    info.expect(200).await;
    let mut info = bob_dialog.request(InDialogMethod::Info, None).await;
    let mut at_alice = alice.receive("INFO").await;
    assert_eq!(via_at(at_alice.request().top_via()), HOME_NORTH, "bob's INFO at alice");
    at_alice.respond(200, "OK").await;
    info.expect(200).await;

    let mut bye = bob_dialog.bye().await;
    let mut at_alice = alice.receive("BYE").await;
    assert_eq!(via_at(at_alice.request().top_via()), HOME_NORTH, "bob's BYE at alice");
    at_alice.respond(200, "OK").await;
    bye.expect(200).await;
    run.finish().await;
}

/// The keepalive the stack originates in each leg's dialog, an in-dialog
/// OPTIONS every interval, leaves from that leg's home.
#[tokio::test(start_paused = true)]
async fn the_keepalive_probes_each_leg_from_its_home() {
    let run = TwoHomes::start_with(
        "two-homes-keepalive",
        |p| HomeRoutes::new(NORTH).route(NORTH, p.bob, SOUTH),
        |sut| sut.tune(|c| c.keepalive_interval_sec = KEEPALIVE.as_secs() as i64),
    )
    .await;
    let (alice, bob) = (&run.alice, &run.bob);
    let mut call = alice.invite(bob).with_sdp(OFFER_SDP).through(run.sut.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;

    run.h.advance(KEEPALIVE).await;
    let mut at_alice = alice.receive("OPTIONS").await;
    assert_eq!(via_at(at_alice.request().top_via()), HOME_NORTH, "the keepalive at alice");
    at_alice.respond(200, "OK").await;
    let mut at_bob = bob.receive("OPTIONS").await;
    assert_eq!(via_at(at_bob.request().top_via()), HOME_SOUTH, "the keepalive at bob");
    at_bob.respond(200, "OK").await;

    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    run.finish().await;
}
