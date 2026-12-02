//! A runner's own vital task, watched beside the worker's: its end is the
//! exit of a loop task that ended, before or during a drain.

use super::*;

/// A task of the runner's that has ended, its handle.
async fn ended_task() -> tokio::task::AbortHandle {
    let task = tokio::spawn(async {});
    let handle = task.abort_handle();
    task.await.expect("the task ran");
    handle
}

/// The runner's vital task ended: the exit of a worker's own vital task that
/// ends, the queued CDRs written and the releases flushed, exit non-zero.
#[tokio::test(start_paused = true)]
async fn a_runners_vital_task_that_ends_flushes_the_releases_closes_the_cdrs_and_exits_non_zero() {
    let (w, sink) = worker_with_slow_sink(Duration::from_millis(500)).await;
    for n in 0..4 {
        w.core.cdr().write(&a_terminated_call(n), 2_000).await;
    }
    let watched = Watched::of(&w.core, LOOP_EXIT).with_vital("runner_task", ended_task().await);
    let code = tokio::time::timeout(
        Duration::from_secs(10),
        serve_watched(&w.core, "test", BOUNDS, watched, unwatched(), pending(), pending()),
    )
    .await
    .expect("the runner's task stops the worker");
    assert_eq!(code, ExitCode::FAILURE);
    assert_eq!(w.flushes(ReleaseFlushOutcome::Empty), 1, "the release flush ran");
    assert_eq!(sink.written.snapshot().len(), 4, "every queued CDR is written before the exit");
    assert!(w.core.readiness().is_draining(), "it reads draining on its way out");
}

/// The runner's vital task ending during a drain cuts it short: the exit is
/// the vital task's, before the drain's grace, no drain exit counted.
#[tokio::test(start_paused = true)]
async fn a_runners_vital_task_that_ends_mid_drain_cuts_it_short_and_exits_non_zero() {
    let w = worker().await;
    w.ringing_call().await;
    w.withdraw();
    let runner = tokio::spawn(tokio::time::sleep(Duration::from_millis(1_500)));
    let watched = Watched::of(&w.core, LOOP_EXIT).with_vital("runner_task", runner.abort_handle());
    let start = tokio::time::Instant::now();
    let serve = serve_watched(&w.core, "test", BOUNDS, watched, unwatched(), pending(), pending());
    let drain_under_way = async {
        tokio::time::sleep(Duration::from_millis(1_000)).await;
        assert!(w.core.readiness().is_draining(), "the drain is under way");
        pending::<()>().await;
    };
    let code = tokio::select! {
        code = serve => code,
        _ = drain_under_way => unreachable!(),
    };
    assert_eq!(code, ExitCode::FAILURE);
    assert!(start.elapsed() < BOUNDS.grace, "cut short, not waited out: {:?}", start.elapsed());
    assert_eq!(w.flushes(ReleaseFlushOutcome::Empty), 1, "the release flush ran");
    for reason in ["quiescent", "caught_up", "grace", "grace_peers_behind"] {
        assert_eq!(w.core.metrics().drain_exits(reason), 0, "no drain exit: {reason}");
    }
}
