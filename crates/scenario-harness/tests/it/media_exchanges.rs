//! The media rules read a run's SIP as offers and their outcomes: an offer
//! a failure final refuses changes nothing (RFC 3264 §4, RFC 3261 §14.1),
//! so the call's media goes on as before it.

use std::time::Duration;

use rtp_wire::{PayloadType, RtpHeader, Seq, Ssrc, Timestamp};
use scenario_harness::Harness;
use sip_net::UdpEndpoint;

const OFFER: &str = "v=0\r\no=alice 2890 2890 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const HOLD: &str = "v=0\r\no=alice 2890 2891 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\na=sendonly\r\n";
const ANSWER: &str = "v=0\r\no=bob 2890 2890 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";
const ALICE_RTP: &str = "127.0.0.1:10000";
const BOB_RTP: &str = "127.0.0.1:20000";
const PTIME: Duration = Duration::from_millis(20);

/// PCMU packet `seq` of `ssrc` sent at `at_ms`, its timestamp following
/// the send instant at 8 kHz.
fn rtp(ssrc: u32, seq: u16, at_ms: u64, marker: bool) -> Vec<u8> {
    let header = RtpHeader {
        marker,
        payload_type: PayloadType::new(0).unwrap(),
        seq: Seq::new(seq),
        timestamp: Timestamp::new(u32::try_from(8 * at_ms).unwrap()),
        ssrc: Ssrc::new(ssrc),
        csrcs: &[],
        extension: None,
        padding: 0,
    };
    let mut buf = [0u8; 256];
    let len = header.write(&[0xd5; 160], &mut buf).unwrap();
    buf[..len].to_vec()
}

/// `from` sends packets `seqs` of `ssrc` to `to`, one every 20 ms, a
/// talkspurt whose first packet is marked.
async fn talk(
    h: &Harness,
    from: &dyn UdpEndpoint,
    to: &dyn UdpEndpoint,
    ssrc: u32,
    seqs: std::ops::Range<u16>,
) {
    let first = seqs.start;
    for seq in seqs {
        let now = u64::try_from(h.recorder().clock().now_ms()).unwrap();
        from.send_to(&rtp(ssrc, seq, now, seq == first), to.local_addr()).await.unwrap();
        h.advance(PTIME).await;
    }
    h.advance(Duration::from_millis(200)).await;
    while to.try_recv().is_some() {}
}

/// Alice puts bob on hold and bob refuses it with a 488: he keeps sending
/// to her as the call's sendrecv session lets him.
#[tokio::test(start_paused = true)]
async fn media_after_a_refused_hold_passes() {
    let h = Harness::new("media-exchanges-refused-hold");
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let (alice_rtp, _) = h.bind_media_peer("alice-rtp", ALICE_RTP).await;
    let (bob_rtp, _) = h.bind_media_peer("bob-rtp", BOB_RTP).await;
    let mut call = alice.invite(&bob).with_sdp(OFFER).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).send().await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    talk(&h, &*bob_rtp, &*alice_rtp, 0xb, 0..5).await;

    let mut hold = dialog.reinvite(Some(HOLD)).await;
    bob.receive("INVITE").await.respond(488, "Not Acceptable Here").await;
    hold.expect(488).await;
    talk(&h, &*bob_rtp, &*alice_rtp, 0xb, 5..10).await;

    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    drop((alice_rtp, bob_rtp));
    let report = h.finish().await;
    assert_eq!(report.media_findings(), []);
}
