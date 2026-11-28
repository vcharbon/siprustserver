//! The media rules at `finish`: a run with a media plane is checked against
//! the rules inside each flow and against the descriptions its SIP carried.
//! A breach fails the run like an RFC finding, charged to the party that
//! sent the packet, and a waiver on that party covers it as it covers a SIP
//! finding; the report keeps every media finding.

use std::net::SocketAddr;
use std::time::Duration;

use rtp_rules::Kind;
use rtp_wire::{PayloadType, RtpHeader, Seq, Ssrc, Timestamp};
use scenario_harness::run::RunReport;
use scenario_harness::{expect_failure, Harness, WaiverScope};
use sip_net::BindUdpOpts;

const SDP_OFFER: &str = "v=0\r\no=alice 2890 2890 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const SDP_ANSWER: &str = "v=0\r\no=bob 2890 2890 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";
const ALICE_RTP: &str = "127.0.0.1:10000";
const BOB_RTP: &str = "127.0.0.1:20000";
const MALLORY_RTP: &str = "127.0.0.1:30000";
const ELEMENT: &str = "127.0.0.1:40000";
const PTIME: Duration = Duration::from_millis(20);

/// PCMU packet `seq` of `ssrc`, its first marked.
fn rtp(ssrc: u32, seq: u16) -> Vec<u8> {
    let header = RtpHeader {
        marker: seq == 0,
        payload_type: PayloadType::new(0).unwrap(),
        seq: Seq::new(seq),
        timestamp: Timestamp::new(160 * u32::from(seq)),
        ssrc: Ssrc::new(ssrc),
        csrcs: &[],
        extension: None,
        padding: 0,
    };
    let mut buf = [0u8; 256];
    let len = header.write(&[0xd5; 160], &mut buf).unwrap();
    buf[..len].to_vec()
}

/// Who sends what besides alice's ten packets during the call.
#[derive(Clone, Copy)]
struct Media {
    /// Mallory sends ten packets of her own to bob's media address.
    intrude: bool,
    /// Alice sends the first packet of a new source once the BYE was
    /// answered.
    late: bool,
}

const CLEAN: Media = Media { intrude: false, late: false };
const INTRUDED: Media = Media { intrude: true, late: false };

/// An answered call between alice and bob in which alice sends ten packets
/// to bob's media address, with what `media` adds; hung up, finished, after
/// `prepare` declared what it declares on the harness.
async fn call(name: &str, media: Media, prepare: impl FnOnce(&Harness)) -> RunReport {
    let Media { intrude, late } = media;
    let h = Harness::new(name);
    prepare(&h);
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let (alice_rtp, _) = h.bind_media_peer("alice-rtp", ALICE_RTP).await;
    let (bob_rtp, _) = h.bind_media_peer("bob-rtp", BOB_RTP).await;
    let (mallory_rtp, _) = h.bind_media_peer("mallory", MALLORY_RTP).await;
    let mut call = alice.invite(&bob).with_sdp(SDP_OFFER).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(SDP_ANSWER).send().await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;

    for seq in 0..10 {
        alice_rtp.send_to(&rtp(0xa, seq), bob_rtp.local_addr()).await.unwrap();
        if intrude {
            mallory_rtp.send_to(&rtp(0xbad, seq), bob_rtp.local_addr()).await.unwrap();
        }
        h.advance(PTIME).await;
    }
    h.advance(Duration::from_millis(200)).await;
    while bob_rtp.try_recv().is_some() {}

    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    if late {
        alice_rtp.send_to(&rtp(0xb, 0), bob_rtp.local_addr()).await.unwrap();
        h.advance(Duration::from_millis(200)).await;
        while bob_rtp.try_recv().is_some() {}
    }
    drop((alice_rtp, bob_rtp, mallory_rtp));
    h.finish().await
}

/// Alice sent the BYE: the session ended for her at its send (RFC 3261
/// §15.1.1), 200 ms before her late packet.
#[tokio::test(start_paused = true)]
async fn media_after_its_sender_sent_the_bye_fails_the_run() {
    let failed = expect_failure(async {
        call("media-rules-after-bye", Media { intrude: false, late: true }, |_| {}).await;
    })
    .await;
    assert_eq!(
        failed.digest(),
        "red because media rule media-lifetime fired (charged to alice-rtp)"
    );
    assert!(
        failed.panic.contains("after-end: sent 200 ms after the session ended"),
        "{}",
        failed.panic
    );
}

#[tokio::test(start_paused = true)]
async fn media_between_the_described_addresses_passes_with_no_media_finding() {
    let report = call("media-rules-clean", CLEAN, |_| {}).await;
    assert_eq!(report.media().records().len(), 10);
    assert_eq!(report.media_findings(), []);
}

#[tokio::test(start_paused = true)]
async fn media_from_an_address_no_description_states_fails_the_run_charged_to_its_sender() {
    let failed = expect_failure(async {
        call("media-rules-intruder", INTRUDED, |_| {}).await;
    })
    .await;
    assert_eq!(failed.digest(), "red because media rule media-address fired (charged to mallory)");
    assert!(
        failed.panic.contains("unstated: from 127.0.0.1:30000, which no description states (×10)"),
        "{}",
        failed.panic
    );
}

#[tokio::test(start_paused = true)]
async fn a_waiver_on_the_sending_party_covers_its_media_finding_which_the_report_keeps() {
    let report = call("media-rules-waived", INTRUDED, |h| {
        h.waive(WaiverScope::rule("media-address", "mallory intrudes").on_party("mallory"));
    })
    .await;
    let kinds: Vec<Kind> = report.media_findings().iter().map(|f| f.kind).collect();
    assert_eq!(kinds, [Kind::AddressUnstated]);
}

#[tokio::test(start_paused = true)]
async fn a_media_waiver_that_covers_nothing_fails_the_run() {
    let failed = expect_failure(async {
        call("media-rules-dead-waiver", CLEAN, |h| {
            h.waive(WaiverScope::rule("media-address", "mallory intrudes").on_party("mallory"));
        })
        .await;
    })
    .await;
    assert!(failed.digest().contains("declared audit waiver(s) that matched no finding"));
}

/// An element bound through the media network relays alice's packet to bob
/// and sends bob a packet that never reached it: invented, charged to no
/// party: no lane names the element's port.
#[tokio::test(start_paused = true)]
async fn a_packet_out_of_an_element_equal_to_none_in_fails_the_run() {
    let failed = expect_failure(async {
        let h = Harness::new("media-rules-invented");
        let element: SocketAddr = ELEMENT.parse().unwrap();
        let media = h.media_element("relay");
        let relay = media.network().bind_udp(BindUdpOpts::new(element, 64)).await.unwrap();
        media.pair(element, element);
        let (alice_rtp, _) = h.bind_media_peer("alice-rtp", ALICE_RTP).await;
        let (bob_rtp, bob_at) = h.bind_media_peer("bob-rtp", BOB_RTP).await;
        alice_rtp.send_to(&rtp(0xa, 0), element).await.unwrap();
        let packet = relay.recv().await.unwrap();
        relay.send_to(&packet.raw, bob_at).await.unwrap();
        h.advance(PTIME).await;
        relay.send_to(&rtp(0xa, 1), bob_at).await.unwrap();
        h.advance(PTIME).await;
        while bob_rtp.try_recv().is_some() {}
        h.finish().await;
    })
    .await;
    assert_eq!(
        failed.digest(),
        "red because media rule media-pass-through fired (charged to no party)"
    );
    assert!(
        failed.panic.contains("invented: left 127.0.0.1:40000, equal to no packet that reached it"),
        "{}",
        failed.panic
    );
}
