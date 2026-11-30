use super::*;

use media_harness::player::Codec;
use pivot_schema::media::StreamRtcp;

use crate::media::plan::Played;

/// Leg A playing the fixture's stream 0 for `span_ms`, whose capture
/// shows `reports` RTCP compounds `p50_ms` apart.
fn reporting(span_ms: u64, reports: u64, p50_ms: u64) -> LegPlan {
    let mut stream = crate::media::figures::tests::document().media.unwrap().streams.remove(0);
    stream.span_us = span_ms * 1000;
    stream.rtcp = Some(StreamRtcp { packets: reports, interval_us_p50: Some(p50_ms * 1000) });
    LegPlan {
        leg: "A".into(),
        plays: vec![Played { index: 0, stream, codec: Codec::Pcmu, ptime_ms: 20 }],
        unplayed: Vec::new(),
        reference: Default::default(),
    }
}

fn interval_of(plan: &LegPlan) -> Option<Duration> {
    let local: SocketAddr = "127.0.0.2:40000".parse().unwrap();
    config(plan, local).stream.reports.map(|reports| reports.interval)
}

fn limit_of(plan: &LegPlan) -> Option<u64> {
    let local: SocketAddr = "127.0.0.2:40000".parse().unwrap();
    config(plan, local).stream.reports.and_then(|reports| reports.limit)
}

#[test]
fn the_report_interval_is_the_stream_s_span_over_its_reports_never_under_rfc_3550_s_5_s() {
    assert_eq!(
        interval_of(&reporting(600, 2, 51)),
        Some(Duration::from_secs(5)),
        "two 51 ms apart"
    );
    assert_eq!(interval_of(&reporting(60_000, 4, 3000)), Some(Duration::from_secs(15)));
    assert_eq!(interval_of(&reporting(20_000, 1, 0)), Some(Duration::from_secs(20)));
}

#[test]
fn an_endpoint_sends_at_most_the_reports_its_stream_s_capture_shows() {
    assert_eq!(limit_of(&reporting(600, 2, 51)), Some(2), "too short for one period");
    assert_eq!(limit_of(&reporting(60_000, 4, 3000)), Some(4));
}

#[tokio::test(start_paused = true)]
async fn finish_counts_the_packets_each_play_withheld_through_its_fold_s_acts() {
    use crate::media::fold::tests::{fold, invite, message, sdp};
    use sip_net::{BindUdpOpts, SignalingNetwork};

    let net = sip_net_testkit::SimulatedSignalingNetwork::new(1);
    let local: SocketAddr = "192.0.2.10:40000".parse().unwrap();
    let plan = fold(0).plan().clone();
    let rtp = net.bind_udp(BindUdpOpts::new(local, 1024)).await.unwrap();
    let player = Player::new(rtp, config(&plan, local)).unwrap();
    let leg = Leg {
        local,
        player: Mutex::new(Some(player)),
        voice: reference_clip(ClipName::Alice),
        fold: Mutex::new(LegFold::new(plan)),
        plays: Mutex::default(),
    };
    let inner =
        Inner { clock: Clock::test_at(0), legs: BTreeMap::from([("A".into(), Arc::new(leg))]) };
    let director = Director { inner: Arc::new(inner), next_port: 0 };
    let tap = director.tap();
    let pause = |ms| tokio::time::sleep(Duration::from_millis(ms));

    tap.datagram("A", Dir::Out, &invite(1, false, &sdp("192.0.2.10:40000", "0", "")));
    let answered = message("SIP/2.0 200 OK", "1 INVITE", true, &sdp("192.0.2.1:30000", "0", ""));
    tap.datagram("A", Dir::In, &answered);
    tap.step("A", "s5");
    pause(200).await;
    tap.datagram("A", Dir::Out, &invite(2, true, &sdp("192.0.2.10:40000", "0", "a=inactive\r\n")));
    pause(200).await;
    tap.datagram("A", Dir::In, &message("SIP/2.0 488 Not Acceptable Here", "2 INVITE", true, ""));
    pause(1000).await;

    let runs = director.finish().await;
    let withheld: Vec<u64> = runs[0]
        .starts
        .iter()
        .filter_map(|start| match start {
            Start::Played { withheld, .. } => Some(*withheld),
            _ => None,
        })
        .collect();
    assert_eq!(withheld, [10], "200 ms closed at a 20 ms packet time");
}

#[test]
fn an_endpoint_whose_stream_s_capture_shows_no_report_sends_none() {
    let silent = reporting(20_000, 0, 0);
    assert_eq!((interval_of(&silent), limit_of(&silent)), (None, None));
}
