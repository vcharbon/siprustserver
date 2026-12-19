//! The media plane of a run: RTP between two parties of a call is on the
//! run's report as one record per packet and one stream view per flow, on
//! the ladder as one bar per stream between the SIP rows it happened
//! between, an SSRC change in mid-call as a second stream that says so, and
//! in a failure dump as the packets sent around the failure. A call with no
//! media opens no media channel and draws no media row.

use std::time::Duration;

use rtp_trace::{Fate, StreamEventKind, StreamOptions};
use rtp_wire::{PayloadType, RtpHeader, Seq, Ssrc, Timestamp};
use scenario_harness::run::RunReport;
use scenario_harness::{expect_failure, report, Harness};
use seq_report::{render_global_txt, render_html, RowKind};
use sip_net::UdpEndpoint;
use sip_net_testkit::{MediaEvent, MEDIA_TAG};

const SDP_OFFER: &str = "v=0\r\no=alice 2890 2890 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n";
const SDP_ANSWER: &str = "v=0\r\no=bob 2890 2890 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n";
const ALICE_RTP: &str = "127.0.0.1:10000";
const BOB_RTP: &str = "127.0.0.1:20000";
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

/// Send packets `0..count` of `ssrc` from `from` to `to`, one per packet
/// time.
async fn talk(h: &Harness, from: &dyn UdpEndpoint, to: &dyn UdpEndpoint, ssrc: u32, count: u16) {
    for seq in 0..count {
        from.send_to(&rtp(ssrc, seq), to.local_addr()).await.unwrap();
        h.advance(PTIME).await;
    }
}

/// An answered call between alice and bob, during which `media` runs on
/// their media ports and bob reads what arrived; hung up, finished. Its
/// report, and whether the recording opened a media channel.
async fn call<F>(name: &str, media: F) -> (RunReport, bool)
where
    F: AsyncFnOnce(&Harness, &dyn UdpEndpoint, &dyn UdpEndpoint),
{
    let h = Harness::new(name);
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let (alice_rtp, _) = h.bind_media_peer("alice-rtp", ALICE_RTP).await;
    let (bob_rtp, _) = h.bind_media_peer("bob-rtp", BOB_RTP).await;
    let mut call = alice.invite(&bob).with_sdp(SDP_OFFER).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(SDP_ANSWER).send().await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;

    media(&h, alice_rtp.as_ref(), bob_rtp.as_ref()).await;
    h.advance(Duration::from_millis(200)).await;
    while bob_rtp.try_recv().is_some() {}

    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    let recorder = h.recorder();
    drop((alice_rtp, bob_rtp));
    let report = h.finish().await;
    let opened = recorder.opened::<MediaEvent>(MEDIA_TAG).is_some();
    (report, opened)
}

/// The kind of each media row of the report's doc, and the stamps of its
/// SIP rows.
fn media_rows(report: &RunReport) -> (Vec<String>, Vec<u64>) {
    let doc = report::seq_doc(report);
    let media = doc
        .rows
        .iter()
        .filter(|r| matches!(r.kind, RowKind::Media { .. }))
        .map(|r| format!("{} {} -> {}", r.label, r.from, r.to.as_deref().unwrap_or("?")))
        .collect();
    let sip = doc.rows.iter().filter(|r| matches!(r.kind, RowKind::Sip { .. })).map(|r| r.seq);
    (media, sip.collect())
}

#[tokio::test(start_paused = true)]
async fn one_stream_is_ten_records_one_view_and_one_bar_between_the_ack_and_the_bye() {
    let (report, opened) = call("media-one-stream", async |h, alice, bob| {
        talk(h, alice, bob, 0x000a_11ce, 10).await;
    })
    .await;

    assert!(opened, "the first packet opened the media channel");
    let trace = report.media();
    assert_eq!(trace.records().len(), 10);
    let seqs: Vec<u16> = trace.records().iter().map(|r| r.seen.rtp().unwrap().seq.get()).collect();
    assert_eq!(seqs, (0..10).collect::<Vec<_>>());
    assert!(trace.records().iter().all(|r| matches!(r.fate, Fate::Delivered { .. })));
    let streams = report.streams(&StreamOptions::default());
    let [stream] = streams.as_slice() else { panic!("one stream: {streams:?}") };
    assert_eq!((stream.packets, stream.lost), (10, 0));
    assert_eq!(stream.last_ms - stream.first_ms, 180);
    let kinds: Vec<StreamEventKind> = stream.events.iter().map(|e| e.kind).collect();
    assert_eq!(kinds, [StreamEventKind::Start, StreamEventKind::Stop]);

    let (media, sip) = media_rows(&report);
    assert_eq!(
        media,
        [
            "RTP 0x000a11ce start · PT 0 127.0.0.1:10000 -> 127.0.0.1:20000",
            "RTP 0x000a11ce stop · 10 packets: 10 delivered, over T+0.180s 127.0.0.1:10000 -> 127.0.0.1:20000",
        ]
    );
    let (ack, bye) = (sip[2], sip[3]);
    assert!(stream.first_stamp > ack && stream.last_stamp < bye, "{sip:?} {stream:?}");

    let doc = report::seq_doc(&report);
    let text = render_global_txt(&doc);
    assert!(
        text.contains(
            "[RTP ] alice-rtp (127.0.0.1:10000) -> bob-rtp (127.0.0.1:20000)  RTP 0x000a11ce start"
        ),
        "{text}"
    );
    assert_eq!(render_html(&doc).matches("class=\"media-bar\"").count(), 1);
}

#[tokio::test(start_paused = true)]
async fn an_ssrc_change_in_mid_call_is_a_second_bar_marked_as_the_change() {
    let (report, _) = call("media-ssrc-change", async |h, alice, bob| {
        talk(h, alice, bob, 1, 5).await;
        talk(h, alice, bob, 2, 5).await;
    })
    .await;

    let (media, _) = media_rows(&report);
    let labels: Vec<&str> = media.iter().map(|m| m.split(" 127.").next().unwrap()).collect();
    assert_eq!(
        labels,
        [
            "RTP 0x00000001 start · PT 0",
            "RTP 0x00000001 stop · 5 packets: 5 delivered, over T+0.080s",
            "RTP 0x00000002 start · PT 0",
            "RTP 0x00000002 SSRC change from 0x00000001",
            "RTP 0x00000002 stop · 5 packets: 5 delivered, over T+0.080s",
        ]
    );
    let html = render_html(&report::seq_doc(&report));
    assert_eq!(html.matches("class=\"media-bar\"").count(), 2);
}

#[tokio::test(start_paused = true)]
async fn a_call_with_no_media_opens_no_media_channel_and_draws_no_media() {
    let (report, opened) = call("media-none", async |_, _, _| {}).await;
    assert!(!opened, "no media channel was opened");
    assert!(report.media().is_empty());
    let (media, sip) = media_rows(&report);
    assert!(media.is_empty());
    assert_eq!(sip.len(), 5);
    let text = render_global_txt(&report::seq_doc(&report));
    assert!(text.contains("  Rows: 5  (sip=5, repl=0, lifecycle=0)\n"), "{text}");
}

#[tokio::test(start_paused = true)]
async fn the_failure_dump_lists_the_packets_sent_within_its_window_of_the_failure() {
    let failed = expect_failure(async {
        let h = Harness::new("media-dump-window");
        let (alice, _) = h.bind_media_peer("alice-rtp", ALICE_RTP).await;
        let (bob, _) = h.bind_media_peer("bob-rtp", BOB_RTP).await;
        talk(&h, alice.as_ref(), bob.as_ref(), 0x000a_11ce, 20).await;
        panic!("bob never heard the tone");
    })
    .await;

    assert_eq!(failed.digest(), "bob never heard the tone");
    let [dump] = failed.dumps.as_slice() else { panic!("one dump: {:?}", failed.dumps) };
    let section = dump
        .split("── media (packets within 100 ms of the failure) ──\n")
        .nth(1)
        .and_then(|rest| rest.split("\n──").next())
        .unwrap_or_else(|| panic!("a media section: {dump}"));
    assert!(
        section.contains(
            "SSRC 0x000a11ce: 20 packets: 16 delivered, 4 with no fate seen, T+0.000s .. T+0.380s"
        ),
        "{section}"
    );
    assert!(section.contains("packets sent within 100 ms of the failure at T+0.400s:"));
    let listed: Vec<&str> = section
        .lines()
        .filter_map(|l| l.split(" seq ").nth(1))
        .filter_map(|rest| rest.split(' ').next())
        .collect();
    assert_eq!(listed, ["15", "16", "17", "18", "19"], "{section}");
}

#[tokio::test(start_paused = true)]
async fn the_failure_dump_reads_the_streams_with_the_options_the_run_names() {
    let failed = expect_failure(async {
        let h = Harness::new("media-dump-options");
        h.read_streams_with(StreamOptions { gap_ms: 30, ..StreamOptions::default() });
        let (alice, _) = h.bind_media_peer("alice-rtp", ALICE_RTP).await;
        let (bob, _) = h.bind_media_peer("bob-rtp", BOB_RTP).await;
        talk(&h, alice.as_ref(), bob.as_ref(), 7, 3).await;
        h.advance(Duration::from_millis(40)).await;
        talk(&h, alice.as_ref(), bob.as_ref(), 7, 3).await;
        panic!("bob heard a stutter");
    })
    .await;

    let [dump] = failed.dumps.as_slice() else { panic!("one dump: {:?}", failed.dumps) };
    assert!(dump.contains("RTP 0x00000007 gap of 60 ms"), "under the default 100 ms, none: {dump}");
}
