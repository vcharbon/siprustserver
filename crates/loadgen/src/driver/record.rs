//! The record of a call that never ran: refused before any datagram.

use std::sync::Arc;
use std::time::Duration;

use crate::class::{CallOutcome, ResultClass};
use crate::outcome::OutcomeSink;
use crate::report::{CallEvidence, RenderedSample, Reporter};
use crate::scenarios::ScenarioId;

/// Record a call that never ran, refused before any datagram; its outcome.
pub(super) fn record_unrun(
    reporter: &Reporter,
    outcomes: &Option<Arc<OutcomeSink>>,
    id: ScenarioId,
    outcome: CallOutcome,
) -> CallOutcome {
    if let Some(sink) = outcomes {
        match &outcome {
            CallOutcome::Rejected(reason) => sink.not_placed(id, reason),
            _ => sink.generator_failure(id, "bind_refused"),
        }
    }
    let class = ResultClass::from(&outcome);
    let case = outcome.case(None);
    let sample = reporter.wants_sample(id, &class, &case).then(|| RenderedSample {
        html: None,
        detail: outcome.detail(),
        e2e_ms: 0.0,
    });
    reporter.record(
        id,
        &outcome,
        &case,
        Duration::ZERO,
        &[],
        CallEvidence { sample, ..CallEvidence::default() },
    );
    outcome
}
