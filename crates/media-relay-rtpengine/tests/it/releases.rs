//! A release whose reply grows with every source a party sends from: the
//! relay's SSRC table, passed over unread, and in the tags an SSRC the
//! caller's media took in and one the callee's sent out, which the reader
//! keeps. Up to [`SOURCES_KEPT`] sources the release carries its report;
//! past them the statistics pass the reader's bound and the release is
//! still a release, with no report, counted. Any other command's reply past
//! the bound is unreadable.

use b2bua::anchor::{
    AnchorCommand, AnchorPort, AnchorSideId, Answer, Direction, Far, Release, SessionReport,
    SideReport, Tally, Unreachable,
};

use crate::relay::{at, Bench};
use crate::statistics::{reply, stream, tag_of_sources};

const SESSION: &str = "example-1";

/// The most sources a release reply of this layout holds with its report
/// read: each source is 22 values in the tags, its entry of the media that
/// took it in and of the one that sent it out.
const SOURCES_KEPT: u64 = 181;

/// The reply of a release whose caller sent from `sources` SSRCs.
fn of_sources(sources: u64) -> String {
    let ssrcs: Vec<u64> = (0..sources).map(|n| 7_000_002 + n).collect();
    let tags = [
        tag_of_sources("caller", &[stream((19, 1919), (29, 2929))], &ssrcs, &[]),
        tag_of_sources("callee", &[stream((37, 3737), (47, 4747))], &[], &ssrcs),
    ];
    reply(&tags, &ssrcs)
}

async fn released(bench: &Bench, reply: &str) -> Answer {
    let port = bench.port.clone();
    let release = AnchorCommand::Release(Release::new(SESSION));
    let sent = tokio::spawn(async move { port.send(&release).await });
    let delete = bench.next().await;
    assert_eq!(delete.command(), "delete");
    bench.reply(&delete, reply).await;
    sent.await.unwrap().unwrap()
}

#[tokio::test(start_paused = true)]
async fn a_release_reply_of_as_many_sources_as_the_reader_keeps_is_released_with_its_report() {
    let bench = Bench::new().await;
    let answer = released(&bench, &of_sources(SOURCES_KEPT)).await;
    let side = |received: (u64, u64), sent: (u64, u64)| SideReport {
        received: Tally { packets: received.0, bytes: received.1 },
        sent: Tally { packets: sent.0, bytes: sent.1 },
        ..SideReport::default()
    };
    assert_eq!(
        answer,
        Answer::Released(SessionReport {
            caller: Some(side((19, 1919), (29, 2929))),
            callee: Some(side((37, 3737), (47, 4747))),
        })
    );
    let counters = bench.port.counters();
    assert_eq!((counters.released, counters.reports_unread, counters.unreadable), (1, 0, 0));
}

#[tokio::test(start_paused = true)]
async fn a_release_reply_of_one_source_more_is_released_with_no_report_counted() {
    let bench = Bench::new().await;
    let answer = released(&bench, &of_sources(SOURCES_KEPT + 1)).await;
    assert_eq!(answer, Answer::Released(SessionReport::default()));
    let counters = bench.port.counters();
    assert_eq!((counters.released, counters.reports_unread, counters.unreadable), (1, 1, 0));
}

#[tokio::test(start_paused = true)]
async fn a_far_address_reply_of_more_values_than_the_reader_reads_is_unreadable() {
    let bench = Bench::new().await;
    let port = bench.port.clone();
    let far = Far::new(
        SESSION,
        AnchorSideId::Callee,
        at("203.0.113.62:17000"),
        None,
        Direction::SendRecv,
    );
    let sent = tokio::spawn(async move { port.send(&AnchorCommand::Far(far)).await });
    let request = bench.next().await;
    bench.reply(&request, &of_sources(SOURCES_KEPT + 1)).await;
    let unreadable =
        "rtpengine reply unreadable: the body is no bencode value: more than 4096 values";
    assert_eq!(sent.await.unwrap(), Err(Unreachable(unreadable.into())));
    assert_eq!(bench.port.counters().unreadable, 1);
}

#[tokio::test(start_paused = true)]
async fn a_release_reply_past_the_bound_whose_tags_are_no_dictionary_is_unreadable() {
    let bench = Bench::new().await;
    let port = bench.port.clone();
    let release = AnchorCommand::Release(Release::new(SESSION));
    let sent = tokio::spawn(async move { port.send(&release).await });
    let delete = bench.next().await;
    let tags = format!("l{}e", "i0e".repeat(5_000));
    bench.reply(&delete, &format!("d4:tags{tags}6:result2:oke")).await;
    let unreadable = "rtpengine reply unreadable: the key \"tags\" has the wrong type";
    assert_eq!(sent.await.unwrap(), Err(Unreachable(unreadable.into())));
    let counters = bench.port.counters();
    assert_eq!((counters.released, counters.reports_unread, counters.unreadable), (0, 0, 1));
}
