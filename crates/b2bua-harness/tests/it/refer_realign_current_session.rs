//! A blind transfer realigns the transfer target C on the transferee A's
//! session as it stands at the transfer, not as her INVITE described it.
//!
//! A changes her session after her INVITE: a re-INVITE moves her audio port,
//! narrows her audio formats and takes her video stream down to port 0 (RFC
//! 3264 §8.2, §8.3). An offerer must be ready to receive what it offers (§5.1),
//! so what C is told of A's session in the realign exchange is her current
//! one: the moved port, the narrowed formats, the video stream rejected.

use b2bua_harness::{settle_until, B2buaSut};
use scenario_harness::Harness;
use sip_message::generators::InDialogMethod;
use sip_message::parser::custom::CustomParser;
use sip_message::{SipMessage, SipParser};

/// A's offer in her INVITE: audio on two formats, video live.
const ALICE_OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0 8\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\nm=video 10100 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\na=sendrecv\r\n";
/// B's answer to [`ALICE_OFFER`], both streams accepted.
const BOB_ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0 8\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\nm=video 20100 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\na=sendrecv\r\n";
/// A's re-offer: audio moved to [`ALICE_AUDIO_PORT`] and narrowed to PCMA,
/// video taken down to port 0.
const ALICE_REOFFER: &str = "v=0\r\no=alice 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10010 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\nm=video 0 RTP/AVP 96\r\n";
/// B's answer to [`ALICE_REOFFER`].
const BOB_REANSWER: &str = "v=0\r\no=bob 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\nm=video 0 RTP/AVP 96\r\n";
/// C's answer to the held offer that dials it: its audio stream, offered at
/// port 0, rejected (RFC 3264 §6).
const CHARLIE_FIRST_ANSWER: &str = "v=0\r\no=charlie 9 8 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 0 RTP/AVP 0 8\r\na=inactive\r\n";
/// C's description in its 2xx to the realign re-INVITE, its session one
/// version up: audio on both formats and video live.
const CHARLIE_REALIGN_SDP: &str = "v=0\r\no=charlie 9 9 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30000 RTP/AVP 0 8\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\nm=video 30100 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\na=sendrecv\r\n";
/// A's answer to C's description relayed to her, from her current session.
const ALICE_REALIGN_ANSWER: &str = "v=0\r\no=alice 1 3 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10010 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\nm=video 0 RTP/AVP 96\r\n";

/// A's audio port after her re-offer.
const ALICE_AUDIO_PORT: &str = "10010";

const ALICE_PORT: u16 = 7721;
const BOB_PORT: u16 = 7722;
const B2BUA_PORT: u16 = 7723;
const CHARLIE_PORT: u16 = 7724;

/// The `port` and formats of each `m=` line of `sdp`, in order.
fn media_lines(sdp: &str) -> Vec<(String, Vec<String>)> {
    sdp.lines()
        .filter_map(|l| l.strip_prefix("m="))
        .map(|m| {
            let fields: Vec<&str> = m.split(' ').collect();
            let port = fields.get(1).copied().unwrap_or_default().to_string();
            (port, fields.iter().skip(3).map(|f| (*f).to_string()).collect())
        })
        .collect()
}

/// A re-offers her session after her INVITE (port move, format narrowing,
/// video at port 0), B REFERs her to C, and the transfer completes: the last
/// description of A's that C receives on the realign exchange (the re-INVITE
/// or its ACK) states her moved audio port, PCMA alone, and video rejected.
#[tokio::test(start_paused = true)]
async fn the_target_is_given_the_transferees_current_session() {
    let h = Harness::with_transit_delay("refer-realign-current-session", 1);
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

    let mut reoffer = alice_dialog.request(InDialogMethod::Invite, Some(ALICE_REOFFER)).await;
    bob.receive("INVITE").await.respond(200, "OK").with_sdp(BOB_REANSWER).await;
    reoffer.expect(200).await;
    alice_dialog.ack(None).await;
    bob.receive("ACK").await;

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
    let c_cseq = c_realign.request().cseq().seq();
    c_realign.respond(200, "OK").with_sdp(CHARLIE_REALIGN_SDP).await;
    let mut a_realign = alice.receive("INVITE").await;
    a_realign.respond(200, "OK").with_sdp(ALICE_REALIGN_ANSWER).await;
    alice.receive("ACK").await;
    charlie.receive("ACK").await;

    let told: Vec<String> = h
        .wire_entries()
        .into_iter()
        .filter(|e| e.from == b2bua.addr && e.to == charlie.addr())
        .filter(|e| sip_message::sniff::cseq_number(&e.raw) == Some(c_cseq))
        .filter_map(|e| match CustomParser::new().parse(&e.raw) {
            Ok(SipMessage::Request(r)) => Some(String::from_utf8_lossy(r.body()).into_owned()),
            _ => None,
        })
        .filter(|body| !body.is_empty())
        .collect();
    let session = told.last().expect("C is told A's session on the realign exchange");
    let media = media_lines(session);
    assert_eq!(media.len(), 2, "A's two streams: {session}");
    assert_eq!(media[0].0, ALICE_AUDIO_PORT, "A's audio port as she moved it: {session}");
    assert_eq!(media[0].1, ["8"], "A's audio formats as she narrowed them: {session}");
    assert_eq!(media[1].0, "0", "A's video as she took it down (RFC 3264 §8.2): {session}");

    bob.receive("BYE").await.respond(200, "OK").await;
    let mut alice_bye = alice_dialog.bye().await;
    charlie.receive("BYE").await.respond(200, "OK").await;
    alice_bye.expect(200).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}
