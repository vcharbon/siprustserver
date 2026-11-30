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
