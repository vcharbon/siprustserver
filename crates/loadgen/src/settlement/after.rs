//! The steps a finished call hands its hold's [`Tail`]: the outcome record
//! write, the ladder fold, and the reading of the bytes its judge state
//! held.
//!
//! [`Tail`]: super::hold::Tail

use std::sync::Arc;

use scenario_harness::realcall::LossNotes;
use scenario_harness::JudgeState;

use crate::class::CallOutcome;
use crate::mux::CallTally;
use crate::outcome::wire::Refusal;
use crate::outcome::{CallWire, OutcomeSink};
use crate::report::{JudgeBytes, Reporter};
use crate::scenarios::ScenarioId;

/// What writes the call's outcome record into `sink` from `wire`'s facts as
/// they stand when it runs, the call ended at `ended_at_ms`, less the
/// refusals `excused` names then ([`CallWire::excuse`]).
pub(super) fn outcome_write(
    sink: Option<Arc<OutcomeSink>>,
    wire: Option<CallWire>,
    id: ScenarioId,
    outcome: CallOutcome,
    ended_at_ms: i64,
    excused: impl FnOnce() -> Vec<Refusal> + Send,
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
    /// [`Tail::finish`]: super::hold::Tail::finish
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
