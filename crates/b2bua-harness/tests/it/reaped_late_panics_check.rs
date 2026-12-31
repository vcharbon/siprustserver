//! The reaped check covers what panicked under the worker, the parser
//! included, and goes on to the end of the run: a panic as the run settles,
//! its calls judged, fails it too.

use b2bua_harness::B2buaScene;

/// One call, hung up and reaped.
async fn a_call_over(name: &str) -> B2buaScene {
    let s = B2buaScene::new(name).await;
    let mut dialog = s.establish().await;
    s.hangup(&mut dialog).await;
    s
}

#[tokio::test(start_paused = true)]
#[should_panic(expected = "handler defect: 1 turn(s) of the SUT panicked")]
async fn a_datagram_that_panics_the_parser_fails_the_reaped_check() {
    let s = a_call_over("reaped-parser-panic").await;
    s.b2bua.txn_metrics().count_parse_panic();
    let _ = s.finish().await;
}

#[tokio::test(start_paused = true)]
#[should_panic(expected = "handler defect: 1 turn(s) of the SUT panicked")]
async fn a_panic_as_the_run_settles_fails_it() {
    let s = a_call_over("reaped-late-panic").await;
    let metrics = s.b2bua.metrics().clone();
    s.h.settle_before_finish(async move { metrics.bump_replica_reap_panic() });
    let _ = s.finish().await;
}
