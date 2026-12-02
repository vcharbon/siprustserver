//! The steps a finished call hands its hold's [`Tail`]: the outcome record
//! write, the ladder fold, and the reading of the bytes its judge state
//! held, which frees the call's loss-fact store.
//!
//! [`Tail`]: super::hold::Tail

use std::sync::Arc;

use rfc_rules::loss::LossFacts;
use scenario_harness::{AgentBinder, JudgeState, LossRefusal};

use crate::class::CallOutcome;
use crate::driver::{LossViews, LossViewsSlot};
use crate::loss_store::LossStore;
use crate::mux::CallTally;
use crate::outcome::{CallWire, OutcomeSink, Produced};
use crate::report::{JudgeBytes, Reporter};
use crate::scenarios::ScenarioId;

/// What the record states beside the call's wire facts: the case of its
/// class, and the messages its tally holds when the record is written.
pub(super) struct Producing {
    pub(super) tally: Arc<CallTally>,
    pub(super) case: String,
}

/// What writes the call's outcome record into `sink` from `wire`'s facts as
/// they stand when it runs, the call ended at `ended_at_ms`, less the
/// failures the refusals `excused` names then explain ([`CallWire::excuse`]).
pub(super) fn outcome_write(
    sink: Option<Arc<OutcomeSink>>,
    wire: Option<CallWire>,
    id: ScenarioId,
    outcome: CallOutcome,
    (ended_at_ms, producing): (i64, Producing),
    excused: impl FnOnce() -> Vec<LossRefusal> + Send,
) -> impl FnOnce() + Send {
    move || {
        if let (Some(sink), Some(wire)) = (sink, wire) {
            wire.excuse(&excused());
            let messages = producing.tally.snapshot();
            let produced = Produced { case: &producing.case, messages: &messages };
            crate::outcome::write_call(&sink, id, &wire.facts(), &outcome, ended_at_ms, &produced);
        }
    }
}

/// Where a one-call run is handed the call's loss facts, as its store and
/// its recording state them once its traffic is over.
pub(super) struct Views {
    slot: LossViewsSlot,
    recorded: Option<Box<dyn Fn() -> LossFacts + Send + Sync>>,
}

impl Views {
    /// The views of the call `binder` binds, handed to `slot`.
    pub(super) fn new(slot: LossViewsSlot, binder: &AgentBinder) -> Self {
        let recorded = binder.recorded_loss_facts();
        let recorded = recorded.map(|r| Box::new(r) as Box<dyn Fn() -> LossFacts + Send + Sync>);
        Views { slot, recorded }
    }

    fn hand(self, losses: &LossStore) {
        let views = LossViews { store: losses.loss_facts(), recording: self.recorded.map(|r| r()) };
        *self.slot.lock().unwrap() = Some(views);
    }
}

/// A call's judge state beside its wire facts: its UAs' dialog judges, its
/// loss-fact store and the facts its outcome record states; the reporter
/// told what they hold, and a one-call run its loss facts.
pub(super) struct Judged {
    pub(super) reporter: Arc<Reporter>,
    pub(super) state: JudgeState,
    pub(super) losses: Arc<LossStore>,
    pub(super) wire: Option<CallWire>,
    pub(super) views: Option<Views>,
}

impl Judged {
    /// What hands the reporter the bytes the judge state holds when it runs,
    /// as the `id` call's, then frees the call's loss-fact store: the step
    /// [`Tail::finish`] runs last, once the call's traffic is over.
    ///
    /// [`Tail::finish`]: super::hold::Tail::finish
    pub(super) fn reading(self, id: ScenarioId) -> impl FnOnce() + Send {
        move || {
            let bytes = |n: usize| n as u64;
            let store = self.losses.held_bytes();
            let held = JudgeBytes {
                dialogs: bytes(self.state.dialogs_held_bytes()),
                loss_facts: bytes(store.facts),
                departures: bytes(store.departures),
                call_wire: bytes(self.wire.as_ref().map_or(0, CallWire::held_bytes)),
            };
            self.reporter.record_judge_bytes(id, held);
            if let Some(views) = self.views {
                views.hand(&self.losses);
            }
            self.losses.free();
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
