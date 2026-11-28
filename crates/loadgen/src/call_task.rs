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
