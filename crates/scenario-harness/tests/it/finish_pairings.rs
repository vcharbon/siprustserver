//! `Harness::finish` pairs the halves of a compliant recording once: the gate
//! and its waivers read one projection, and neither audit has a finding to
//! position.

use scenario_harness::Harness;

const SDP_OFFER: &str = "v=0\r\no=alice 2890 2890 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 49170 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n";
const SDP_ANSWER: &str = "v=0\r\no=bob 2890 2890 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 49180 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n";

/// A complete INVITE/200/ACK/BYE/200 dialog on `h`.
async fn call(h: &Harness) {
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let mut call = alice.invite(&bob).with_sdp(SDP_OFFER).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(SDP_ANSWER).send().await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
}

/// The audit of a compliant run finds nothing to position, so the gate's own
/// wire entries, which its waivers read too, are the only pairing `finish` runs.
#[tokio::test(start_paused = true)]
async fn finish_pairs_a_compliant_recording_once() {
    let h = Harness::new("finish-pairs-once");
    call(&h).await;
    sip_net_testkit::take_pairings();
    let report = h.finish().await;
    assert_eq!(sip_net_testkit::take_pairings(), 1, "pairings one finish ran");
    assert_eq!(report.entries().len(), 5, "the report still projects the call");
}
