//! The media rules read a run's SIP as offers and their outcomes, each
//! description its dialog end's: an offer a failure final refuses changes
//! nothing (RFC 3264 §4, RFC 3261 §14.1), so the call's media goes on as
//! before it; a challenged INVITE's retry carries the session on (RFC 3261
//! §8.1.3.5, §22.2); a proxy between the ends states nothing of its own.
//! A run dropped without `finish` is gated by the media rules too.

use std::net::SocketAddr;
use std::time::Duration;

use rtp_wire::{PayloadType, RtpHeader, Seq, Ssrc, Timestamp};
use scenario_harness::{expect_failure, Harness, Party};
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

const CALL_ID: &str = "media-exchanges-challenged@127.0.0.1";
const FROM_TAG: &str = "alice-tag";

/// Bob challenges alice's INVITE with a 407; her authenticated retry under
/// the same Call-ID and From tag, the next CSeq, is answered: the call's
/// media is the retry's session's, which the 407 did not end.
#[tokio::test(start_paused = true)]
async fn media_of_a_challenged_invites_retry_passes() {
    let h = Harness::new("media-exchanges-challenged");
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let (alice_rtp, _) = h.bind_media_peer("alice-rtp", ALICE_RTP).await;
    let (bob_rtp, _) = h.bind_media_peer("bob-rtp", BOB_RTP).await;
    let mut first = alice.invite(&bob).identity(CALL_ID, FROM_TAG).with_sdp(OFFER).send().await;
    bob.receive("INVITE")
        .await
        .respond(407, "Proxy Authentication Required")
        .with_header("Proxy-Authenticate", "Digest realm=\"bob\", nonce=\"n1\"")
        .await;
    first.expect(407).await;
    bob.receive("ACK").await;
    let mut call = alice
        .invite(&bob)
        .identity(CALL_ID, FROM_TAG)
        .cseq(Party::Caller.first_cseq() + 1)
        .with_header(
            "Proxy-Authorization",
            "Digest username=\"alice\", realm=\"bob\", nonce=\"n1\", uri=\"sip:bob@127.0.0.1\", \
             response=\"0123456789abcdef0123456789abcdef\"",
        )
        .with_sdp(OFFER)
        .send()
        .await;
    bob.receive("INVITE").await.respond(200, "OK").with_sdp(ANSWER).send().await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    talk(&h, &*alice_rtp, &*bob_rtp, 0xa, 0..5).await;
    talk(&h, &*bob_rtp, &*alice_rtp, 0xb, 0..5).await;

    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    drop((alice_rtp, bob_rtp));
    let report = h.finish().await;
    assert_eq!(report.media_findings(), []);
}

/// A proxy forwards every message between alice and bob. Alice's BYE
/// reaches the proxy a hop before bob: bob's packet sent in between is
/// inside the call for him.
#[tokio::test(start_paused = true)]
async fn media_through_a_proxy_is_judged_by_the_dialogs_ends() {
    let h = Harness::new("media-exchanges-proxied");
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let proxy = h.proxy("proxy", "127.0.0.1:5080").await;
    let (alice_at, bob_at): (SocketAddr, SocketAddr) =
        ("127.0.0.1:5060".parse().unwrap(), "127.0.0.1:5070".parse().unwrap());
    let (alice_rtp, _) = h.bind_media_peer("alice-rtp", ALICE_RTP).await;
    let (bob_rtp, _) = h.bind_media_peer("bob-rtp", BOB_RTP).await;
    let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
    proxy.forward_request(bob_at).await;
    bob.receive("INVITE").await.respond(200, "OK").with_sdp(ANSWER).send().await;
    proxy.forward_response(alice_at).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    proxy.forward_request(bob_at).await;
    bob.receive("ACK").await;
    talk(&h, &*alice_rtp, &*bob_rtp, 0xa, 0..5).await;
    talk(&h, &*bob_rtp, &*alice_rtp, 0xb, 0..5).await;

    let mut bye = dialog.bye().await;
    proxy.forward_request(bob_at).await;
    h.advance(Duration::from_millis(50)).await;
    let now = u64::try_from(h.recorder().clock().now_ms()).unwrap();
    bob_rtp.send_to(&rtp(0xb, 5, now, true), alice_rtp.local_addr()).await.unwrap();
    bob.receive("BYE").await.respond(200, "OK").await;
    proxy.forward_response(alice_at).await;
    bye.expect(200).await;
    h.advance(Duration::from_millis(200)).await;
    while alice_rtp.try_recv().is_some() {}
    drop((alice_rtp, bob_rtp));
    let report = h.finish().await;
    assert_eq!(report.media_findings(), []);
}

/// Mallory sends to bob in a run that never reaches `finish`: the Drop
/// backstop fails it on the media rules as on the SIP rules.
#[tokio::test(start_paused = true)]
async fn a_run_dropped_without_finish_is_gated_by_the_media_rules() {
    let failed = expect_failure(async {
        let h = Harness::new("media-exchanges-dropped");
        let (mallory, _) = h.bind_media_peer("mallory", "127.0.0.1:30000").await;
        let (bob_rtp, _) = h.bind_media_peer("bob-rtp", BOB_RTP).await;
        talk(&h, &*mallory, &*bob_rtp, 0xbad, 0..3).await;
        drop((mallory, bob_rtp));
        let alice = h.agent("alice", "127.0.0.1:5060").await;
        let bob = h.agent("bob", "127.0.0.1:5070").await;
        let mut call = alice.invite(&bob).with_sdp(OFFER).send().await;
        bob.receive("INVITE").await.respond(200, "OK").with_sdp(ANSWER).send().await;
        call.expect(200).await;
        let mut dialog = call.ack().await;
        bob.receive("ACK").await;
        let mut bye = dialog.bye().await;
        bob.receive("BYE").await.respond(200, "OK").await;
        bye.expect(200).await;
        drop(h);
    })
    .await;
    assert_eq!(failed.digest(), "red because media rule media-address fired (charged to mallory)");
}

/// A proxy forks alice's INVITE to bob and to carol (RFC 3261 §16.6).
/// Carol's branch fails with a 486, which the proxy absorbs; bob answers.
/// Each branch is a dialog of its own (§13.2.1): carol's failure refuses
/// the offer for no one but her, and ends nothing bob's 200 began.
#[tokio::test(start_paused = true)]
async fn media_of_a_forked_call_whose_other_branch_failed_passes() {
    let h = Harness::new("media-exchanges-forked");
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let carol = h.agent("carol", "127.0.0.1:5072").await;
    let proxy = h.proxy("proxy", "127.0.0.1:5080").await;
    let alice_at: SocketAddr = "127.0.0.1:5060".parse().unwrap();
    let (bob_at, carol_at): (SocketAddr, SocketAddr) =
        ("127.0.0.1:5070".parse().unwrap(), "127.0.0.1:5072".parse().unwrap());
    let (alice_rtp, _) = h.bind_media_peer("alice-rtp", ALICE_RTP).await;
    let (bob_rtp, _) = h.bind_media_peer("bob-rtp", BOB_RTP).await;
    let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
    let branches = proxy.fork_request(&[bob_at, carol_at]).await;
    carol.receive("INVITE").await.respond(486, "Busy Here").await;
    proxy.absorb_failure(&branches[1], carol_at).await;
    carol.receive("ACK").await;
    bob.receive("INVITE").await.respond(200, "OK").with_sdp(ANSWER).send().await;
    proxy.forward_response(alice_at).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    proxy.forward_request(bob_at).await;
    bob.receive("ACK").await;
    talk(&h, &*alice_rtp, &*bob_rtp, 0xa, 0..5).await;
    talk(&h, &*bob_rtp, &*alice_rtp, 0xb, 0..5).await;

    let mut bye = dialog.bye().await;
    proxy.forward_request(bob_at).await;
    bob.receive("BYE").await.respond(200, "OK").await;
    proxy.forward_response(alice_at).await;
    bye.expect(200).await;
    drop((alice_rtp, bob_rtp));
    let report = h.finish().await;
    assert_eq!(report.media_findings(), []);
}

/// Bob's offer, its stream moved to [`BOB_MOVED_RTP`].
const BOB_MOVED: &str = "v=0\r\no=bob 2890 2891 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20002 RTP/AVP 0\r\n";
const BOB_MOVED_RTP: &str = "127.0.0.1:20002";

/// Alice's INVITE carries no offer: bob offers in a reliable 183, alice
/// answers in its PRACK (RFC 3262 §5), and bob's 200 repeats his
/// description, which offers nothing once the exchange is complete (RFC
/// 3261 §13.3.1.4). Bob then moves his stream with a re-INVITE alice
/// accepts; alice sending on to his old address breaks rule 8.
#[tokio::test(start_paused = true)]
async fn media_to_an_address_a_delayed_offer_moved_away_from_fails_the_run() {
    let failed = expect_failure(async {
        let h = Harness::new("media-exchanges-delayed-offer");
        let alice = h.agent("alice", "127.0.0.1:5060").await;
        let bob = h.agent("bob", "127.0.0.1:5070").await;
        let (alice_rtp, _) = h.bind_media_peer("alice-rtp", ALICE_RTP).await;
        let (bob_rtp, _) = h.bind_media_peer("bob-rtp", BOB_RTP).await;
        let (bob_moved, _) = h.bind_media_peer("bob-moved-rtp", BOB_MOVED_RTP).await;
        let mut call = alice.invite(&bob).with_header("Supported", "100rel").send().await;
        let mut uas = bob.receive("INVITE").await;
        uas.respond(183, "Session Progress").reliable(1).with_sdp(ANSWER).send().await;
        let shown = call.expect(183).await;
        let tag = shown.to().tag().map(str::to_owned).expect("the 183's To tag");
        let rack = format!("1 {} INVITE", Party::Caller.first_cseq());
        let mut prack = call
            .send_request(sip_message::generators::InDialogMethod::Prack)
            .with_to_tag(&tag)
            .with_rack(&rack)
            .with_sdp(OFFER)
            .send()
            .await;
        bob.receive("PRACK").await.respond(200, "OK").await;
        prack.expect(200).await;
        uas.respond(200, "OK").with_sdp(ANSWER).send().await;
        call.expect(200).await;
        let mut dialog = call.ack().await;
        bob.receive("ACK").await;
        talk(&h, &*alice_rtp, &*bob_rtp, 0xa, 0..5).await;

        let mut bob_dialog = uas.dialog();
        let mut moving = bob_dialog.reinvite(Some(BOB_MOVED)).await;
        alice.receive("INVITE").await.respond(200, "OK").with_sdp(OFFER).send().await;
        moving.expect(200).await;
        bob_dialog.ack(None).await;
        alice.receive("ACK").await;
        talk(&h, &*alice_rtp, &*bob_rtp, 0xa, 5..10).await;

        let mut bye = dialog.bye().await;
        bob.receive("BYE").await.respond(200, "OK").await;
        bye.expect(200).await;
        drop((alice_rtp, bob_rtp, bob_moved));
        h.finish().await;
    })
    .await;
    assert_eq!(
        failed.digest(),
        "red because media rule media-address fired (charged to alice-rtp)"
    );
}
