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
use scenario_harness::{expect_failure, Harness, ListenerQuality, WaiverScope};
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
    rtp_at(ssrc, seq, 160 * u32::from(seq))
}

/// PCMU packet `seq` of `ssrc` at `timestamp`, its first marked.
fn rtp_at(ssrc: u32, seq: u16, timestamp: u32) -> Vec<u8> {
    let header = RtpHeader {
        marker: seq == 0,
        payload_type: PayloadType::new(0).unwrap(),
        seq: Seq::new(seq),
        timestamp: Timestamp::new(timestamp),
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

/// A call between alice and bob in which bob sends `early` packets to
/// alice's media address before his answer describes his own, then alice
/// ten to his once it does, mallory ten of her own to bob's where
/// `intrude`; hung up, finished, under the product's measure.
async fn early_call(name: &str, early: u16, intrude: bool) -> RunReport {
    early_call_at(name, (early, PTIME), intrude).await
}

/// [`early_call`], bob's `early` packets of `ptime` each, their timestamps
/// stepping by `ptime` at 8000 Hz.
async fn early_call_at(name: &str, (early, ptime): (u16, Duration), intrude: bool) -> RunReport {
    let ticks = u32::try_from(ptime.as_millis() * 8).unwrap();
    let h = Harness::new(name);
    h.listener_quality(ListenerQuality::DEFAULT);
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let (alice_rtp, _) = h.bind_media_peer("alice-rtp", ALICE_RTP).await;
    let (bob_rtp, _) = h.bind_media_peer("bob-rtp", BOB_RTP).await;
    let (mallory_rtp, _) = h.bind_media_peer("mallory", MALLORY_RTP).await;
    let mut call = alice.invite(&bob).with_sdp(SDP_OFFER).send().await;
    let mut uas = bob.receive("INVITE").await;
    for seq in 0..early {
        let packet = rtp_at(0xb, seq, ticks * u32::from(seq));
        bob_rtp.send_to(&packet, alice_rtp.local_addr()).await.unwrap();
        h.advance(ptime).await;
    }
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
    while alice_rtp.try_recv().is_some() {}
    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    drop((alice_rtp, bob_rtp, mallory_rtp));
    h.finish().await
}

/// Bob sends five packets before his answer describes his media: the run
/// passes, the measure showing a 100 ms cut at the start of his stream.
#[tokio::test(start_paused = true)]
async fn media_before_its_senders_description_passes_with_its_cut_shown() {
    let report = early_call("media-rules-early-short", 5, false).await;
    let early: Vec<_> =
        report.rfc_findings().iter().filter(|f| f.rule == "media-lifetime").collect();
    assert_eq!(early.len(), 1, "{:?}", report.rfc_findings());
    assert!(early[0].advisory, "{early:?}");
    assert_eq!(early[0].charged.as_deref(), Some(BOB_RTP), "{early:?}");
    assert!(early[0].detail.contains("(×5)"), "{early:?}");
    let figure = format!("cut-at-start: {BOB_RTP} → {ALICE_RTP} SSRC 0x0000000b: ");
    assert!(early[0].detail.starts_with(&figure), "{early:?}");
    assert!(early[0].detail.contains("(×5); cut at the start 100 ms ("), "{early:?}");
}

/// Bob's packets before his answer are of 30 ms: the measure counts his
/// cut by his stream's own packet time, 5 packets 150 ms.
#[tokio::test(start_paused = true)]
async fn media_before_its_senders_description_is_cut_by_its_own_packet_time() {
    let early = (5, Duration::from_millis(30));
    let report = early_call_at("media-rules-early-30-ms", early, false).await;
    let early: Vec<_> =
        report.rfc_findings().iter().filter(|f| f.rule == "media-lifetime").collect();
    assert_eq!(early.len(), 1, "{:?}", report.rfc_findings());
    assert!(early[0].detail.contains("(×5); cut at the start 150 ms ("), "{early:?}");
}

/// Bob sends 2 s before his answer describes his media: the measure fails
/// the run, the cut past its start window, charged to him.
#[tokio::test(start_paused = true)]
async fn media_two_seconds_before_its_senders_description_fails_the_run_by_the_measure() {
    let failed = expect_failure(async {
        early_call("media-rules-early-long", 100, false).await;
    })
    .await;
    assert_eq!(
        failed.digest(),
        "red because the media measure failed: media-lifetime measured (charged to bob-rtp)"
    );
    let figure = "cut at the start 2000 ms, cut at the start past the 500 ms start window";
    assert!(failed.panic.contains(figure), "{}", failed.panic);
}

/// A run both the gate and the measure fail: the gate's finding comes
/// first, the intruder's packet failing at once.
#[tokio::test(start_paused = true)]
async fn a_run_the_gate_and_the_measure_fail_reads_the_gate_first() {
    let failed = expect_failure(async {
        early_call("media-rules-early-intruded", 100, true).await;
    })
    .await;
    assert!(
        failed.digest().starts_with("red because media rule media-address fired"),
        "{}",
        failed.panic
    );
    assert!(failed.digest().contains("(charged to mallory)"), "{}", failed.panic);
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

/// An element named relay relays alice's packet to bob and sends bob a
/// packet that never reached it: invented, charged to the element by its
/// name.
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
        "red because media rule media-pass-through fired (charged to relay)"
    );
    assert!(
        failed.panic.contains("invented: left 127.0.0.1:40000, equal to no packet that reached it"),
        "{}",
        failed.panic
    );
}

/// Side A and side B of an element named relay, paired.
const RELAY_A: &str = "127.0.0.1:40000";
const RELAY_B: &str = "127.0.0.1:40002";

/// Alice sends `seqs` to the relay's side A, each timestamped at its send,
/// which forwards to bob from side B, as each reaches it, the ones
/// `forwards` keeps; finished after `prepare` declared what it declares.
async fn relayed(
    name: &str,
    seqs: &[u16],
    forwards: impl Fn(u16) -> bool,
    prepare: impl FnOnce(&Harness),
) -> RunReport {
    let h = Harness::new(name);
    prepare(&h);
    let (a, b): (SocketAddr, SocketAddr) = (RELAY_A.parse().unwrap(), RELAY_B.parse().unwrap());
    let element = h.media_element("relay");
    let side_a = element.network().bind_udp(BindUdpOpts::new(a, 64)).await.unwrap();
    let side_b = element.network().bind_udp(BindUdpOpts::new(b, 64)).await.unwrap();
    element.pair(a, b);
    let (alice_rtp, _) = h.bind_media_peer("alice-rtp", ALICE_RTP).await;
    let (bob_rtp, bob_at) = h.bind_media_peer("bob-rtp", BOB_RTP).await;
    for seq in seqs {
        let now = u32::try_from(h.recorder().clock().now_ms()).unwrap();
        alice_rtp.send_to(&rtp_at(0xa, *seq, 8 * now), a).await.unwrap();
        h.advance(PTIME).await;
        let packet = side_a.recv().await.unwrap();
        if forwards(*seq) {
            side_b.send_to(&packet.raw, bob_at).await.unwrap();
        }
    }
    h.advance(PTIME).await;
    while bob_rtp.try_recv().is_some() {}
    h.finish().await
}

/// The relay keeps packet 2: the gap out of it is the relay's own finding,
/// charged to it by its name.
#[tokio::test(start_paused = true)]
async fn a_finding_on_an_elements_copy_alone_is_charged_to_the_element() {
    let failed = expect_failure(async {
        relayed("media-rules-element-gap", &[0, 1, 2, 3], |seq| seq != 2, |_| {}).await;
    })
    .await;
    assert_eq!(failed.digest(), "red because media rule media-sequence fired (charged to relay)");
}

#[tokio::test(start_paused = true)]
async fn a_waiver_on_the_element_covers_a_finding_on_its_copy() {
    let report = relayed(
        "media-rules-element-waived",
        &[0, 1, 2, 3],
        |seq| seq != 2,
        |h| {
            h.waive(WaiverScope::rule("media-sequence", "the relay keeps one").on_party("relay"));
        },
    )
    .await;
    let gaps: Vec<_> =
        report.media_findings().iter().filter(|f| f.kind == Kind::SequenceGap).collect();
    assert_eq!(gaps.len(), 1, "{:?}", report.media_findings());
    assert_eq!(gaps[0].from, RELAY_B.parse::<SocketAddr>().unwrap());
}

/// Alice skips sequence 2 on purpose, which the relay forwards faithfully:
/// the gap is hers alone, and her waiver covers it.
#[tokio::test(start_paused = true)]
async fn a_partys_breach_through_an_element_is_hers_alone() {
    let report = relayed(
        "media-rules-breach-relayed",
        &[0, 1, 3, 4],
        |_| true,
        |h| {
            h.waive(WaiverScope::rule("media-sequence", "alice skips one").on_party("alice-rtp"));
        },
    )
    .await;
    let gaps: Vec<SocketAddr> = report
        .media_findings()
        .iter()
        .filter(|f| f.kind == Kind::SequenceGap)
        .map(|f| f.from)
        .collect();
    assert_eq!(gaps, [ALICE_RTP.parse::<SocketAddr>().unwrap()]);
}
