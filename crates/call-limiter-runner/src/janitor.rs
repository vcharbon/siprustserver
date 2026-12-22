//! The limiter's janitor: the periodic sweep that drops the sets whose lease
//! lapsed on a store no request reaches. Its state is the store's, so a run
//! that panics is counted (`limiter_task_restarts_total{task}`) and made
//! again (ADR-0051 §5).

use std::time::Duration;

use metric_catalogue::{Dim, Family, Labels};
use task_restart::Restarts;
use tokio::task::JoinHandle;

/// The janitor's task name.
pub const JANITOR: &str = "janitor";

/// Every task name, in counter order: the `task` label's values.
pub const TASKS: [&str; 1] = [JANITOR];

/// The restarts of the runner's tasks in this process.
pub static RESTARTS: Restarts<{ TASKS.len() }> = Restarts::new(TASKS);

pub const TASK_RESTARTS: Family = Family::counter(
    "limiter_task_restarts_total",
    Labels::Product(&[Dim::new("task", &TASKS)]),
    "Runs of a long-lived limiter task that panicked and were made again, by task; each one is a defect, expected 0.",
);

/// The families [`prometheus_text`] renders, in exposition order.
pub const FAMILIES: &[Family] = &[TASK_RESTARTS];

/// Prometheus exposition of [`FAMILIES`].
pub fn prometheus_text() -> String {
    let mut s = String::new();
    TASK_RESTARTS.render(&mut s, |series| RESTARTS.count_at(series.at(0)));
    s
}

/// Spawn the janitor: one `sweep` at once, then one `period` after each. A
/// sweep returns how many sets it dropped; one that panics ends the run, and
/// the next run starts with a sweep.
pub fn spawn<S>(period: Duration, sweep: S) -> JoinHandle<()>
where
    S: Fn() -> u64 + Clone + Send + 'static,
{
    task_restart::spawn_restarting(&RESTARTS, JANITOR, move || run(period, sweep.clone()))
}

async fn run(period: Duration, sweep: impl Fn() -> u64) {
    loop {
        let lapsed = sweep();
        if lapsed > 0 {
            tracing::info!(lapsed, "janitor dropped sets whose lease lapsed");
        }
        tokio::time::sleep(period).await;
    }
}

#[cfg(test)]
mod tests;
