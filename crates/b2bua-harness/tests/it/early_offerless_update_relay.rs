//! An offerless UPDATE on an early dialog is relayed end to end, in either
//! direction, once a provisional with a To tag has created that dialog,
//! reliable or not: RFC 3311 sets no reliability precondition on an UPDATE
//! that carries no offer (§5.1), and each peer answers it itself.

use b2bua_harness::{settle_until, B2buaSut};
use scenario_harness::Harness;
use sip_message::generators::InDialogMethod;

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n";

/// After an unreliable 180, the caller's offerless UPDATE reaches the callee,
/// who answers it, and the callee's reaches the caller, who answers it; each
/// 200 is relayed back to the UPDATE's sender.
#[tokio::test(start_paused = true)]
async fn an_offerless_early_update_is_relayed_both_ways_after_an_unreliable_180() {
    let h = Harness::with_transit_delay("b2bua-early-offerless-update-both-ways", 1);
    let alice = h.agent_auto("alice").await;
    let bob = h.agent_auto("bob").await;
    let b2bua = B2buaSut::route_all_to(&bob.addr().ip().to_string(), bob.addr().port())
        .start(&h, "b2bua", &h.next_addr().to_string())
        .await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    let a_tag = call.expect(180).await.to().tag().expect("the early dialog's tag").to_string();

    let mut from_alice = call.send_request(InDialogMethod::Update).with_to_tag(&a_tag).send().await;
    let mut at_bob = bob.receive("UPDATE").await;
    assert!(at_bob.request().body().is_empty(), "relayed without a body");
    at_bob.respond(200, "OK").await;
    from_alice.expect(200).await;

    let mut early = uas.dialog();
    let mut from_bob = early.request(InDialogMethod::Update, None).await;
    let mut at_alice = alice.receive("UPDATE").await;
    assert_eq!(at_alice.request().from().tag(), Some(a_tag.as_str()), "on her early dialog");
    assert!(at_alice.request().body().is_empty(), "relayed without a body");
    at_alice.respond(200, "OK").await;
    from_bob.expect(200).await;

    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;

    settle_until(|| b2bua.is_reaped()).await;
    alice.drain().await;
    bob.drain().await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}
