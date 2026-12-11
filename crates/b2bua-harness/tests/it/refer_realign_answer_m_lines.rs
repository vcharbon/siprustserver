//! The transferee's answer to the transfer target's realign offer reaches
//! the target in the ACK with the target's m-lines alone (RFC 3264 §6): the
//! slot the transferee's session keeps beyond the target's offer, which she
//! received padded at port 0 (RFC 3264 §8), stays on her dialog.

use b2bua_harness::{settle_until, B2buaSut};
use scenario_harness::Harness;
use sip_message::generators::InDialogMethod;

/// A's offer in her INVITE: audio and video.
const ALICE_OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\na=sendrecv\r\nm=video 10100 RTP/AVP 96\r\na=sendrecv\r\n";
const BOB_ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\na=sendrecv\r\nm=video 20100 RTP/AVP 96\r\na=sendrecv\r\n";
/// C's answer to the held offer that dials it: its audio stream rejected.
const CHARLIE_FIRST_ANSWER: &str = "v=0\r\no=charlie 9 8 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 0 RTP/AVP 8\r\na=inactive\r\n";
/// C's offer in its 2xx to the offerless realign re-INVITE: audio alone.
const CHARLIE_REALIGN_OFFER: &str = "v=0\r\no=charlie 9 9 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30000 RTP/AVP 8\r\na=sendrecv\r\n";
/// A's answer to C's offer as she receives it, her video slot at port 0.
const ALICE_REALIGN_ANSWER: &str = "v=0\r\no=alice 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10004 RTP/AVP 8\r\na=sendrecv\r\nm=video 0 RTP/AVP 96\r\n";

const ALICE_PORT: u16 = 7731;
const BOB_PORT: u16 = 7732;
const B2BUA_PORT: u16 = 7733;
const CHARLIE_PORT: u16 = 7734;

/// The `m=` lines of `sdp`, in order.
fn m_lines(sdp: &str) -> Vec<&str> {
    sdp.lines().filter(|l| l.starts_with("m=")).collect()
}

/// B REFERs A, a two-stream caller, to C; C's realign offer is audio alone.
/// A receives it with her video slot at port 0 and answers both; the ACK
/// that answers C carries C's one m-line.
#[tokio::test(start_paused = true)]
async fn the_transferees_realign_answer_reaches_the_target_with_its_m_lines() {
    let h = Harness::with_transit_delay("refer-realign-answer-m-lines", 1);
    let alice = h.agent("alice", &format!("127.0.0.1:{ALICE_PORT}")).await;
    let bob = h.agent("bob", &format!("127.0.0.1:{BOB_PORT}")).await;
    let charlie = h.agent("charlie", &format!("127.0.0.1:{CHARLIE_PORT}")).await.transfer_target();
    let b2bua = B2buaSut::route_all_with_refer("127.0.0.1", BOB_PORT)
        .start(&h, "b2bua", &format!("127.0.0.1:{B2BUA_PORT}"))
        .await;

    let mut call = alice.invite(&bob).with_sdp(ALICE_OFFER).through(b2bua.addr).send().await;
    let mut bob_uas = bob.receive("INVITE").await;
    bob_uas.respond(200, "OK").with_sdp(BOB_ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bob_dialog = bob_uas.dialog();

    let x_api_call = format!(
        r#"{{"refer_key":"refer-allow-c","destination":{{"host":"127.0.0.1","port":{CHARLIE_PORT}}}}}"#
    );
    let mut refer = bob_dialog
        .send_request(InDialogMethod::Refer)
        .with_header("Refer-To", &format!("<sip:charlie@127.0.0.1:{CHARLIE_PORT}>"))
        .with_header("X-Api-Call", &x_api_call)
        .send()
        .await;
    refer.expect(202).await;
    bob.receive("NOTIFY").await.respond(200, "OK").await;
    let mut charlie_uas = charlie.receive("INVITE").await;
    charlie_uas.respond(200, "OK").with_sdp(CHARLIE_FIRST_ANSWER).await;
    charlie.receive("ACK").await;
    bob.receive("NOTIFY").await.respond(200, "OK").await;

    let mut c_realign = charlie.receive("INVITE").await;
    c_realign.respond(200, "OK").with_sdp(CHARLIE_REALIGN_OFFER).await;
    let mut a_realign = alice.receive("INVITE").await;
    let offered = String::from_utf8_lossy(a_realign.request().body()).into_owned();
    assert_eq!(
        m_lines(&offered),
        ["m=audio 30000 RTP/AVP 8", "m=video 0 RTP/AVP 96"],
        "C's offer as A receives it, her video slot kept rejected"
    );
    a_realign.respond(200, "OK").with_sdp(ALICE_REALIGN_ANSWER).await;
    alice.receive("ACK").await;
    let ack = charlie.receive("ACK").await;
    let answered = String::from_utf8_lossy(ack.request().body()).into_owned();
    assert_eq!(m_lines(&answered), ["m=audio 10004 RTP/AVP 8"], "A's answer as C receives it");

    bob.receive("BYE").await.respond(200, "OK").await;
    let mut alice_bye = alice_dialog.bye().await;
    charlie.receive("BYE").await.respond(200, "OK").await;
    alice_bye.expect(200).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}
