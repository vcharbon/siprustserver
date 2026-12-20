//! A REFER that does not carry exactly one Refer-To value draws `400 Bad
//! Request` from the B2BUA, the UAS of its dialog (RFC 3515 §2.4.2), and is
//! not relayed: on a call that relays REFER end to end, a REFER whose one
//! Refer-To row states two comma-separated values, and one with none, each
//! draw 400, the peer receives nothing, and the call goes on.

use b2bua_harness::{settle_until, B2buaSut};
use scenario_harness::{Dialog, Harness, WaiverScope};
use sip_message::generators::InDialogMethod;

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";

/// Bob's REFER on `dialog` carrying the Refer-To rows `rows` draws 400.
async fn refused_400(dialog: &mut Dialog, rows: &[&str]) {
    let mut refer = dialog.send_request(InDialogMethod::Refer);
    for row in rows {
        refer = refer.with_header("Refer-To", row);
    }
    let mut refer = refer.send().await;
    let refused = refer.expect(400).await;
    assert_eq!(refused.status(), 400, "a REFER without exactly one Refer-To value draws 400");
}

#[tokio::test(start_paused = true)]
async fn a_refer_without_exactly_one_refer_to_value_is_refused_400_and_not_relayed() {
    let h = Harness::new("refer-refer-to-count-400");
    let alice = h.agent("alice", "127.0.0.1:6940").await;
    let bob = h.agent("bob", "127.0.0.1:6941").await;
    let b2bua =
        B2buaSut::route_all_to("127.0.0.1", 6941).start(&h, "b2bua", "127.0.0.1:6942").await;
    h.waive(
        WaiverScope::rule(
            "refer-one-refer-to",
            "bob's REFERs state zero or two Refer-To values (RFC 3515 §2.4.1), the requests whose 400 is under test",
        )
        .on_party("bob"),
    );

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut bob_uas = bob.receive("INVITE").await;
    bob_uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bob_dialog = bob_uas.dialog();

    refused_400(&mut bob_dialog, &["<sip:charlie@example.com>, <sip:dave@example.com>"]).await;
    refused_400(&mut bob_dialog, &[]).await;
    assert_eq!(alice.drain().await, 0, "no refused REFER reaches the peer");

    let mut alice_bye = alice_dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    alice_bye.expect(200).await;

    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}
