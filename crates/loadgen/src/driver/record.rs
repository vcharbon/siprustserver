//! What the driver hands the reporter beside a call's verdict: the record of
//! a call that never ran, a sample's phase-annotated detail, and the bytes a
//! call's judge state held.

use std::sync::Arc;
use std::time::Duration;

use scenario_harness::realcall::LossNotes;
use scenario_harness::JudgeState;

use crate::class::{CallOutcome, ResultClass};
use crate::ctx::CallCtx;
use crate::mux::CallTally;
use crate::outcome::{CallWire, OutcomeSink};
use crate::report::{CallEvidence, JudgeBytes, RenderedSample, Reporter};
use crate::scenarios::ScenarioId;

/// Record a call that never ran (refused before any datagram) and close its
/// in-flight count.
pub(super) fn record_unrun(
    reporter: &Reporter,
    outcomes: &Option<Arc<OutcomeSink>>,
    id: ScenarioId,
    outcome: CallOutcome,
) {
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
    reporter.dec_inflight();
}

/// What writes the call's outcome record into `sink` from `wire`'s facts as
/// they stand when it runs, the call ended at `ended_at_ms`, less the
/// refusals `excused` names then ([`CallWire::excuse`]).
pub(super) fn outcome_write(
    sink: Option<Arc<OutcomeSink>>,
    wire: Option<CallWire>,
    id: ScenarioId,
    outcome: CallOutcome,
    ended_at_ms: i64,
    excused: impl FnOnce() -> Vec<crate::outcome::wire::Refusal> + Send,
) -> impl FnOnce() + Send {
    move || {
        if let (Some(sink), Some(wire)) = (sink, wire) {
            wire.excuse(&excused());
            crate::outcome::write_call(&sink, id, &wire.facts(), &outcome, ended_at_ms);
        }
    }
}

/// A call's judge state beside its wire facts: its UAs' dialog judges and
/// departure log, its loss notes and the facts its outcome record states;
/// and the reporter told what they hold.
pub(super) struct Judged {
    pub(super) reporter: Arc<Reporter>,
    pub(super) state: JudgeState,
    pub(super) notes: LossNotes,
    pub(super) wire: Option<CallWire>,
}

impl Judged {
    /// What hands the reporter the bytes the judge state holds when it runs,
    /// as the `id` call's: the step [`Tail::finish`] runs last, once the
    /// call's traffic is over.
    ///
    /// [`Tail::finish`]: crate::failed_call::Tail::finish
    pub(super) fn reading(self, id: ScenarioId) -> impl FnOnce() + Send {
        move || {
            let bytes = |n: usize| n as u64;
            let held = JudgeBytes {
                dialogs: bytes(self.state.dialogs_held_bytes()),
                departures: bytes(self.state.departures_held_bytes()),
                loss_notes: bytes(self.notes.held_bytes()),
                call_wire: bytes(self.wire.as_ref().map_or(0, CallWire::held_bytes)),
            };
            self.reporter.record_judge_bytes(id, held);
        }
    }
}

/// What folds the call's messages into its scenario's ladder, once its
/// traffic is over.
pub(super) fn ladder_fold(
    reporter: &Arc<Reporter>,
    id: ScenarioId,
    tally: &Arc<CallTally>,
    outcome: &CallOutcome,
) -> Box<dyn FnOnce() + Send> {
    let (reporter, tally, outcome) = (reporter.clone(), tally.clone(), outcome.clone());
    Box::new(move || reporter.record_messages(id, tally.finish(), &outcome))
}

/// Append the call's lifecycle phase trail (`connected@1234ms`, `reinvited@…`) to
/// a NOK sample's one-line detail, so a sampled failing flow says WHICH phase it
/// reached before it failed.
/// `None`/empty detail (an OK call) is left untouched.
pub(super) fn phase_annotated_detail(detail: Option<String>, ctx: &CallCtx) -> Option<String> {
    let mut detail = detail?;
    // Scenario-attached diagnostic notes (e.g. the actor settle barrier's
    // still-open obligations) — detail-channel only, never a report key.
    let notes = ctx.notes();
    if !notes.is_empty() {
        detail = format!("{detail} [{}]", notes.join("; "));
    }
    let phases = ctx.phases();
    if phases.is_empty() {
        return Some(detail);
    }
    let start = ctx.start_instant();
    let trail = phases
        .iter()
        .map(|(name, at)| format!("{name}@{}ms", at.saturating_duration_since(start).as_millis()))
        .collect::<Vec<_>>()
        .join(", ");
    Some(format!("{detail} [phases: {trail}]"))
}
