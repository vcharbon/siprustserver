//! The spawned task around one placed call.

use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;

use futures::FutureExt;

use crate::outcome::OutcomeSink;
use crate::scenarios::ScenarioId;

/// The spawned task of one placed call: `call` held once, behind its panic
/// boundary. A panic outside the scenario's own boundary (checks, sample
/// rendering, the bookkeeping) is counted as a generator failure: the call
/// wrote no record. Its in-flight count closes as the call unwinds
/// ([`InFlight`](crate::settlement::InFlight)).
pub(crate) fn call_task<F: Future>(
    call: F,
    id: ScenarioId,
    outcomes: Option<Arc<OutcomeSink>>,
) -> impl Future<Output = ()> {
    AssertUnwindSafe(call).catch_unwind().map(move |r| {
        if r.is_err() {
            if let Some(sink) = outcomes {
                sink.generator_failure(id, "panic");
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::{Reporter, ReporterCfg};
    use crate::settlement::InFlight;

    /// A call that panics after an await, outside its scenario's boundary,
    /// leaves the in-flight count as it found it and counts one generator
    /// failure.
    #[tokio::test]
    #[ignore = "slow lane: loadgen"]
    async fn a_call_that_panics_closes_its_in_flight_count() {
        let reporter =
            Arc::new(Reporter::new(ReporterCfg { sample_cap: 0, background_record_every: 0 }));
        let sink = Arc::new(OutcomeSink::in_memory("run-1", "loadgen", "main"));
        let admitted = reporter.clone();
        let call = async move {
            let _in_flight = InFlight::admit(admitted);
            tokio::task::yield_now().await;
            panic!("the call's bookkeeping panicked");
        };
        call_task(call, "basic_call", Some(sink.clone())).await;
        let progress = reporter.progress();
        assert_eq!((progress.placed, progress.in_flight), (1, 0));
        assert_eq!(sink.generator_failures_total(), 1);
    }
}
