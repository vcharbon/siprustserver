//! A party told to tolerate an ACK while it awaits another request absorbs it
//! and answers nothing: an ACK draws no response (RFC 3261 §17).

use std::time::Duration;

use scenario_harness::{Agent, Harness, RunReport};
use sip_message::parser::custom::CustomParser;
use sip_message::{Method, SipMessage, SipParser};

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";

/// Alice's call bob answered, its ACK left unread in bob's queue.
async fn answered(alice: &Agent, bob: &Agent) -> scenario_harness::Dialog {
    let mut call = alice.invite(bob).with_sdp(OFFER).send().await;
    bob.receive("INVITE").await.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    call.ack().await
}

/// The responses `report` recorded whose CSeq names an ACK.
fn responses_to_an_ack(report: &RunReport) -> Vec<String> {
    report
        .entries()
        .iter()
        .filter(|e| match CustomParser::new().parse(&e.raw) {
            Ok(SipMessage::Response(r)) => r.cseq().method() == Method::Ack,
            _ => false,
        })
        .map(|e| e.start_line())
        .collect()
}

#[tokio::test(start_paused = true)]
async fn a_tolerated_ack_ahead_of_the_awaited_request_draws_no_response() {
    let h = Harness::new("tolerated-ack-blocking");
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;

    let mut dialog = answered(&alice, &bob).await;
    let mut bye = dialog.bye().await;
    bob.receive_tolerating("BYE", &["ACK"]).await.respond(200, "OK").await;
    bye.expect(200).await;

    assert_eq!(responses_to_an_ack(&h.finish().await), Vec::<String>::new());
}

#[tokio::test(start_paused = true)]
async fn a_tolerated_ack_already_queued_draws_no_response() {
    let h = Harness::new("tolerated-ack-queued");
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;

    let mut dialog = answered(&alice, &bob).await;
    let mut bye = dialog.bye().await;
    h.advance(Duration::from_millis(100)).await;
    let mut taken = bob.try_receive_tolerating("BYE", &["ACK"]).await.expect("the queued BYE");
    taken.respond(200, "OK").await;
    bye.expect(200).await;

    assert_eq!(responses_to_an_ack(&h.finish().await), Vec::<String>::new());
}
