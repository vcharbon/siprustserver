//! A fork straggler on the south home (RFC 3261 §13.2.2.4): a second remote
//! UA behind the fork bob's network runs answers after the first, its 2xx
//! making an offer the delayed-offer INVITE left to it. The stack ACKs it
//! from the dialled leg's home, its answer rejecting every stream (RFC 3264
//! §6) stating that home's address, and BYEs its dialog from that home.

use b2bua_harness::HomeRoutes;

use super::{connections, ip_of, via_at, TwoHomes, HOME_SOUTH, NORTH, SOUTH};

const WINNER: &str = "bobfork1";
const STRAGGLER: &str = "bobfork2";

const WINNER_OFFER: &str = "v=0\r\no=bob 1 1 IN IP4 198.51.100.1\r\ns=-\r\nc=IN IP4 198.51.100.1\r\nt=0 0\r\nm=audio 20001 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n";
const ALICE_ANSWER: &str = "v=0\r\no=alice 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n";
const STRAGGLER_OFFER: &str = "v=0\r\no=bob 2 1 IN IP4 198.51.100.1\r\ns=-\r\nc=IN IP4 198.51.100.1\r\nt=0 0\r\nm=audio 20002 RTP/AVP 0 8\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";

#[tokio::test(start_paused = true)]
async fn a_straggler_on_the_south_home_is_acked_and_byed_from_it() {
    let run = TwoHomes::start_with(
        "two-homes-straggler",
        |p| HomeRoutes::new(NORTH).route(NORTH, p.bob, SOUTH),
        |sut| sut.tune(|c| c.keepalive_interval_sec = 3_600),
    )
    .await;
    let (alice, bob) = (&run.alice, &run.bob);
    let mut call = alice.invite(bob).through(run.sut.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(180, "Ringing").with_to_tag(WINNER).await;
    call.expect(180).await;
    uas.respond(180, "Ringing").with_to_tag(STRAGGLER).await;
    call.expect(180).await;
    uas.adopt_to_tag(WINNER);
    uas.respond(200, "OK").with_sdp(WINNER_OFFER).await;
    call.expect(200).await;
    let mut dialog = call.ack_with(Some(ALICE_ANSWER)).await;
    bob.receive("ACK").await;

    uas.respond(200, "OK").with_to_tag(STRAGGLER).with_sdp(STRAGGLER_OFFER).await;
    let ack = bob.receive("ACK").await;
    let ack = ack.request();
    assert_eq!(ack.to().tag(), Some(STRAGGLER), "the ACK names the straggler");
    assert_eq!(via_at(ack.top_via()), HOME_SOUTH, "the straggler's ACK's Via");
    let body = String::from_utf8_lossy(ack.body()).into_owned();
    assert!(body.contains("m=audio 0 RTP/AVP 0 8"), "the ACK rejects the stream: {body}");
    assert_eq!(connections(ack.body()), vec![ip_of(HOME_SOUTH)], "the answer's c=: {body}");
    let mut release = bob.receive("BYE").await;
    assert_eq!(release.request().to().tag(), Some(STRAGGLER), "the BYE ends the straggler");
    assert_eq!(via_at(release.request().top_via()), HOME_SOUTH, "the straggler's BYE's Via");
    release.respond(200, "OK").await;

    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    run.finish().await;
}
