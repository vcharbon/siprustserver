//! A REFER refused opens no implicit subscription (RFC 3515 §2.4.4): when the
//! B2BUA relayed bob's REFER to alice and she refused it, a refer NOTIFY of
//! hers crossing the B2BUA's BYE on her dialog reports no subscription the
//! B2BUA holds, and draws 481 (RFC 6665 §4.1.3) and goes no further.

use std::time::Duration;

use b2bua_harness::{settle_until, B2buaSut};
use scenario_harness::Harness;
use sip_message::generators::InDialogMethod;

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";

#[tokio::test(start_paused = true)]
async fn a_notify_of_a_refused_refer_crossing_the_bye_draws_481_and_relays_none() {
    let h = Harness::with_transit_delay("ending-dialog-notify-refused-refer", 1);
    let alice = h.agent_auto("alice").await;
    let bob = h.agent_auto("bob").await;
    let b2bua = B2buaSut::route_all_to(&bob.addr().ip().to_string(), bob.addr().port())
        .start(&h, "b2bua", &h.next_addr().to_string())
        .await;
    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut callee = uas.dialog();

    let refer_to = format!("<sip:carol@{}>", bob.addr());
    let mut refer =
        callee.send_request(InDialogMethod::Refer).with_header("Refer-To", &refer_to).send().await;
    alice.receive("REFER").await.respond(603, "Decline").await;
    refer.expect(603).await;

    callee.bye().await.expect(200).await;
    let mut ours = alice.receive("BYE").await;
    let mut notify = dialog
        .send_request(InDialogMethod::Notify)
        .with_header("Event", "refer")
        .with_header("Subscription-State", "terminated;reason=noresource")
        .with_body("message/sipfrag;version=2.0", b"SIP/2.0 603 Decline\r\n".to_vec())
        .send()
        .await;
    let refused = notify.expect(481).await;
    assert_eq!(refused.to().tag(), Some(dialog.remote_tag()), "in her dialog");
    h.advance(Duration::from_millis(100)).await;
    assert!(bob.try_receive_tolerating("NOTIFY", &[]).await.is_none(), "no NOTIFY reached bob");

    ours.respond(200, "OK").await;
    settle_until(|| b2bua.is_reaped()).await;
    alice.drain().await;
    bob.drain().await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}
