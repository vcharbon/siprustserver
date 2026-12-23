//! The audit's reading of an echo peer (`Harness::echo_party`): its repeats of
//! a request it holds the final to (RFC 3261 §17.1.2.2) are its own declared
//! deviation, and the same repeat of any other party gates.

use std::time::Duration;

use scenario_harness::{Agent, Harness};
use sip_message::generators::InDialogMethod;

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 49170 RTP/AVP 0\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 49180 RTP/AVP 0\r\n";

/// Past T1: a copy this long after the final cannot have crossed it.
const PACE: Duration = Duration::from_millis(600);

/// The INFO requests `from` sent, in wire order.
fn infos(h: &Harness, from: &Agent) -> Vec<Vec<u8>> {
    h.wire_entries()
        .iter()
        .filter(|e| e.from == from.addr() && e.raw.starts_with(b"INFO "))
        .map(|e| e.raw.to_vec())
        .collect()
}

/// A call from `alice` to `bob` ended by her BYE, in which her INFO leaves
/// again more than T1 after its 200: re-sent here when `copied`, else by her
/// own echoes.
async fn call_with_an_answered_info(h: &Harness, alice: &Agent, bob: &Agent, copied: bool) {
    let mut call = alice.invite(bob).with_sdp(OFFER).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut info = dialog.send_request(InDialogMethod::Info).send().await;
    bob.receive("INFO").await.respond(200, "OK").await;
    info.expect(200).await;
    h.advance(PACE).await;
    if copied {
        let sent = infos(h, alice).remove(0);
        alice.try_send_datagram(&sent, bob.addr()).await.expect("the copy leaves");
    }
    h.advance(PACE).await;
    h.end_echoes();
    assert!(infos(h, alice).len() > 1, "the answered INFO left again");
    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
}

#[tokio::test(start_paused = true)]
async fn an_echo_partys_repeat_of_an_answered_request_is_waived() {
    let h = Harness::new("echo-party-repeats");
    h.echo_party("alice", PACE);
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    call_with_an_answered_info(&h, &alice, &bob, false).await;
    h.finish().await;
}

#[tokio::test(start_paused = true)]
#[should_panic(expected = "red because RFC audit rule request-copy-after-final")]
async fn the_same_repeat_of_the_echo_partys_peer_gates() {
    let h = Harness::new("echo-party-peer-repeats");
    h.echo_party("bob", PACE);
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    call_with_an_answered_info(&h, &alice, &bob, true).await;
    h.finish().await;
}
