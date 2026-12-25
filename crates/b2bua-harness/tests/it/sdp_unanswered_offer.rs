//! An offer whose request times out, unanswered, on a call that goes on (a
//! PRACK's, RFC 3262 §5: its timeout ends its transaction alone) leaves the
//! session as it was (RFC 3264 §8), as a refused one does.

use std::time::Duration;

use b2bua_harness::{settle_until, B2buaScene};
use sip_message::generators::InDialogMethod;

/// Past Timer F of the PRACK (RFC 3261 §17.1.2.2).
const PAST_TIMER_F: Duration = Duration::from_secs(33);

fn audio(user: &str, version: u64, port: u16) -> String {
    format!(
        "v=0\r\no={user} {version} IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\n\
         m=audio {port} RTP/AVP 0\r\n"
    )
}

/// bob answers alice's offer in a reliable 183; the PRACK of it offers audio
/// and video, and he never answers it. He then answers the INVITE: alice's
/// next offer, audio alone, reaches him as written.
#[tokio::test(start_paused = true)]
async fn a_stream_of_a_prack_offer_never_answered_is_gone() {
    let s = B2buaScene::new("sdp-prack-offer-timed-out").await;
    let invite = s.alice.invite(&s.bob).with_sdp(&audio("alice 1", 1, 10000));
    let invite = invite.with_header("Supported", "100rel").through(s.b2bua.addr);
    let mut call = invite.send().await;
    let mut uas = s.bob.receive("INVITE").await;
    let answer = audio("bob 7", 1, 20000);
    uas.respond(183, "Session Progress").reliable(1).with_sdp(&answer).await;
    let shown = call.expect(183).await;
    let larger = audio("alice 1", 2, 10002) + "m=video 10004 RTP/AVP 96\r\n";
    let body = Some(("application/sdp".to_string(), larger.clone().into_bytes()));
    let _unanswered = call.try_prack_carrying(&shown, body).await.unwrap();
    let at_bob = s.bob.receive("PRACK").await;
    assert_eq!(at_bob.request().body().as_ref(), larger.as_bytes(), "the offer as written");
    s.h.advance(PAST_TIMER_F).await;

    uas.respond(200, "OK").await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    s.bob.receive("ACK").await;

    let offer = audio("alice 1", 3, 10006);
    let mut reinvite = dialog.request(InDialogMethod::Invite, Some(&offer)).await;
    let mut at_bob = s.bob.receive("INVITE").await;
    let received = String::from_utf8_lossy(at_bob.request().body()).into_owned();
    assert_eq!(received, offer, "her one stream");
    at_bob.respond(200, "OK").with_sdp(&audio("bob 7", 2, 20002)).await;
    reinvite.expect(200).await;
    dialog.ack(None).await;
    s.bob.receive("ACK").await;
    s.hangup(&mut dialog).await;
    settle_until(|| !s.b2bua.cdr_records().is_empty()).await;
    s.finish().await;
}
