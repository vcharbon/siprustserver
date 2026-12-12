//! An answer on an early dialog travels back to the author of the offer in
//! the author's stream order (RFC 3264 §6): where the stack laid that offer
//! out toward the answerer's early dialog, a stream it dropped kept at its
//! slot with port 0 (RFC 3264 §8), the answer reaches the offerer with
//! exactly the offer's m-lines, each stream's answer in the slot of the
//! stream it answers.
//!
//! A test whose party breaks a count on purpose waives that rule on that
//! party alone, never on the B2BUA.

use b2bua_harness::{settle_until, B2buaScene};
use scenario_harness::{Party, ServerTxn, WaiverScope};
use sip_message::generators::InDialogMethod;
use sip_message::header::RSeq;
use sip_message::types::SipResponse;

fn body_of(txn: &ServerTxn) -> String {
    String::from_utf8_lossy(txn.request().body()).into_owned()
}

fn described(origin: &str, m: &str) -> String {
    let at = origin.rsplit(' ').next().unwrap_or_default();
    format!("v=0\r\no={origin}\r\ns=-\r\nc=IN IP4 {at}\r\nt=0 0\r\n{m}")
}

fn alice(version: u64, m: &str) -> String {
    described(&format!("alice 1 {version} IN IP4 192.0.2.10"), m)
}

fn bob(version: u64, m: &str) -> String {
    described(&format!("bob 7 {version} IN IP4 192.0.2.20"), m)
}

fn audio(port: u16) -> String {
    format!("m=audio {port} RTP/AVP 0\r\n")
}

fn video(port: u16) -> String {
    format!("m=video {port} RTP/AVP 96\r\n")
}

fn rseq_of(resp: &SipResponse) -> u32 {
    resp.header::<RSeq>().expect("an RSeq").expect("a readable RSeq").value()
}

/// alice offers audio, video and a second audio stream with `100rel`; bob
/// answers all three in a reliable 183, which alice PRACKs. alice's early
/// UPDATE then drops the video stream from the middle of her list (RFC 3264
/// §8 keeps it at port 0; waived on alice): bob receives it with the video
/// slot at port 0, her second audio in its own slot, and answers the three.
/// His answer reaches alice with her offer's two m-lines, his second audio
/// answering her second audio.
#[tokio::test(start_paused = true)]
async fn an_early_answer_to_an_offer_laid_with_a_dropped_slot_returns_in_the_offers_order() {
    let s = B2buaScene::new("sdp-early-answer-author-order").await;
    s.h.waive(
        WaiverScope::rule(
            "re-offer-m-line-count-monotonic",
            "alice drops a stream on purpose: what bob receives and what his answer is to her \
             is what this test asserts",
        )
        .on_party("alice"),
    );
    let offer = alice(1, &(audio(10000) + &video(10002) + &audio(10004)));
    let mut call = s
        .alice
        .invite(&s.bob)
        .with_header("Supported", "100rel")
        .with_sdp(&offer)
        .through(s.b2bua.addr)
        .send()
        .await;
    let mut uas = s.bob.receive("INVITE").await;
    assert_eq!(body_of(&uas), offer, "alice's offer as written");
    let answer = bob(1, &(audio(20000) + &video(20002) + &audio(20004)));
    uas.respond(183, "Session Progress")
        .with_header("Require", "100rel")
        .with_header("RSeq", "1")
        .with_sdp(&answer)
        .await;
    let early = call.expect(183).await;
    assert_eq!(early.sdp(), Some(answer.as_bytes()), "bob's reliable answer as written");
    let tag = early.to().tag().expect("the early dialog's tag").to_string();
    let mut prack = call
        .send_request(InDialogMethod::Prack)
        .with_to_tag(&tag)
        .with_rack(&format!("{} {} INVITE", rseq_of(&early), Party::Caller.first_cseq()))
        .send()
        .await;
    s.bob.receive("PRACK").await.respond(200, "OK").await;
    prack.expect(200).await;

    let shrunk = alice(2, &(audio(10006) + &audio(10008)));
    let mut update =
        call.send_request(InDialogMethod::Update).with_to_tag(&tag).with_sdp(&shrunk).send().await;
    let mut at_bob = s.bob.receive("UPDATE").await;
    let laid = alice(2, &(audio(10006) + &video(0) + &audio(10008)));
    assert_eq!(body_of(&at_bob), laid, "alice's offer with her dropped video slot at port 0");
    at_bob.respond(200, "OK").with_sdp(&bob(2, &(audio(20006) + &video(0) + &audio(20008)))).await;
    let answered = update.expect(200).await;
    assert_eq!(
        String::from_utf8_lossy(answered.body()),
        bob(2, &(audio(20006) + &audio(20008))),
        "bob's answer in alice's stream order, his second audio in her second audio's slot"
    );

    uas.respond(200, "OK").await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    s.bob.receive("ACK").await;
    s.hangup(&mut alice_dialog).await;
    settle_until(|| !s.b2bua.cdr_records().is_empty()).await;
    s.finish().await;
}
