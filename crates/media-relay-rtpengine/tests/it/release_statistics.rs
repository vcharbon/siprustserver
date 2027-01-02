//! What a release reports of a side beyond its two tallies: its party's RTP by
//! SSRC, the rest of what it sent as RTCP, the last second of it on the epoch in
//! milliseconds, and what the party reported of the media it was sent.

use b2bua::anchor::{
    AnchorCommand, AnchorPort, Answer, Release, Reported, RtpStatistics, SessionReport, SideReport,
    SideStatistics, SourceStatistics, StreamStatistics, Tally,
};

use crate::relay::{s, Bench};
use crate::statistics::{reply, stream, tag, tag_of_sources};

/// A caller of two SSRCs, the `second`'s bytes and packets given, and of RTCP on a port of its own, whose reports the relay
/// averaged on the first, and a callee that listed no SSRC for what it sent.
fn measured(second: (u64, u64)) -> String {
    let rtcp = stream((2, 200), (3, 300)).replace("3:RTP", "4:RTCP");
    let caller = tag_of_sources("caller", &[stream((19, 1900), (29, 2900)), rtcp], &[7, 8], &[]);
    let zeros = format!("{}i0e{}i0e", s("bytes"), s("packets"));
    let average = [("packet loss", 25), ("jitter", 4), ("samples", 3)]
        .map(|(key, value)| format!("{}i{value}e", s(key)))
        .concat();
    let counted = |bytes, packets| format!("{}i{bytes}e{}i{packets}e", s("bytes"), s("packets"));
    let first = format!("{}{}d{average}e", counted(1_200, 12), s("average MOS"));
    let caller =
        caller.replacen(&zeros, &first, 1).replacen(&zeros, &counted(second.0, second.1), 1);
    let callee = tag("callee", &[stream((37, 3700), (47, 4700))]);
    let reply = reply(&[caller, callee], &[7, 8]);
    reply.replacen('d', &format!("d{}i1600000100e", s("last signal")), 1)
}

/// The report of a session whose `delete` the relay answers with `reply`.
async fn released(reply: &str) -> SessionReport {
    let bench = Bench::new().await;
    let port = bench.port.clone();
    let release = AnchorCommand::Release(Release::new("example-1"));
    let sent = tokio::spawn(async move { port.send(&release).await });
    let delete = bench.next().await;
    bench.reply(&delete, reply).await;
    let Answer::Released(report) = sent.await.unwrap().unwrap() else { panic!("released") };
    report
}

#[tokio::test(start_paused = true)]
async fn a_release_reports_the_rtp_and_what_its_party_reported_where_the_relay_tells_it() {
    let report = released(&measured((700, 7))).await;
    let source = |ssrc, packets| {
        let stream = StreamStatistics { packets, ..StreamStatistics::default() };
        SourceStatistics { ssrc, stream }
    };
    let last_at = Some(1_600_000_123_000);
    let statistics = SideStatistics {
        received_rtcp: Some(Tally { packets: 2, bytes: 200 }),
        rtp: Some(RtpStatistics {
            all: StreamStatistics { packets: 19, last_at, ..StreamStatistics::default() },
            unfollowed: None,
            sources: Some(vec![source(7, 12), source(8, 7)]),
        }),
        reported: Some(Reported {
            loss_percent: 25,
            jitter_ms: Some(4),
            round_trip_ms: None,
            samples: 3,
        }),
        ..SideStatistics::default()
    };
    let caller = SideReport {
        received: Tally { packets: 21, bytes: 2_100 },
        sent: Tally { packets: 32, bytes: 3_200 },
        statistics: Some(Box::new(statistics)),
    };
    assert_eq!(report.caller, Some(caller));
    let callee = report.callee.expect("the callee's side");
    assert_eq!((callee.received.packets, callee.statistics), (37, None), "nothing is guessed");
}

#[tokio::test(start_paused = true)]
async fn ssrcs_that_sum_past_what_the_party_sent_split_nothing_into_rtp_and_rtcp() {
    for second in [(700, 10), (1_000, 7)] {
        let caller = released(&measured(second)).await.caller.expect("the caller's side");
        let told = caller.statistics.expect("what its party reported");
        assert_eq!((told.received_rtcp, told.rtp), (None, None), "{second:?}");
        assert!(told.reported.is_some(), "what its party reported stands");
    }
}
