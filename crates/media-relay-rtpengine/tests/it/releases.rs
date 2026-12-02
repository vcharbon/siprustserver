//! A release whose reply holds more values than the reader reads: the
//! relay's SSRC table, which grows with every source a party sends from, is
//! passed over and the sides' report read; a reply whose statistics
//! themselves pass the bound is a release with no report, counted. Any
//! other command's reply past the bound is unreadable.

use b2bua::anchor::{
    AnchorCommand, AnchorPort, AnchorSideId, Answer, Direction, Far, Release, SessionReport,
    SideReport, Tally,
};

use crate::relay::{at, Bench};
use crate::statistics::{reply, ssrc_table, stream, tag};

const SESSION: &str = "example-1";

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
async fn a_release_reply_with_a_table_of_hundreds_of_ssrcs_is_released_with_its_report() {
    let bench = Bench::new().await;
    let tags = [
        tag("caller", &[stream((7, 700), (5, 500))]),
        tag("callee", &[stream((3, 300), (11, 1100))]),
    ];
    let answer = released(&bench, &reply(&tags, &ssrc_table(300))).await;
    let side = |received: (u64, u64), sent: (u64, u64)| SideReport {
        received: Tally { packets: received.0, bytes: received.1 },
        sent: Tally { packets: sent.0, bytes: sent.1 },
    };
    assert_eq!(
        answer,
        Answer::Released(SessionReport {
            caller: Some(side((7, 700), (5, 500))),
            callee: Some(side((3, 300), (11, 1100))),
        })
    );
    let counters = bench.port.counters();
    assert_eq!((counters.released, counters.reports_unread, counters.unreadable), (1, 0, 0));
}

#[tokio::test(start_paused = true)]
async fn a_release_reply_whose_statistics_pass_the_readers_bound_is_released_with_no_report() {
    let bench = Bench::new().await;
    let streams: Vec<String> = (0..400).map(|_| stream((1, 100), (1, 100))).collect();
    let tags = [tag("caller", &streams)];
    let answer = released(&bench, &reply(&tags, "")).await;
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
    bench.reply(&request, &reply(&[], &ssrc_table(300))).await;
    assert!(sent.await.unwrap().is_err());
    assert_eq!(bench.port.counters().unreadable, 1);
}
