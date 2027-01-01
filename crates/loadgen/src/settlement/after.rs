//! The steps a finished call hands its hold's [`Tail`]: the outcome record
//! write (with the class record of a call classed then, and the message
//! sample of a failed call that ran unrecorded), the ladder fold, and the
//! reading of the bytes its judge state held, which frees the call's
//! loss-fact store.
//!
//! [`Tail`]: super::hold::Tail

use std::sync::Arc;
use std::time::Duration;

use rfc_rules::loss::LossFacts;
use scenario_harness::{AgentBinder, JudgeState, LossRefusal};

use super::hold::{Fold, Write};
use super::verdict::Beside;
use crate::class::{CallOutcome, ResultClass};
use crate::driver::{LossViews, LossViewsSlot, SettledSlot};
use crate::loss_store::LossStore;
use crate::mux::CallTally;
use crate::outcome::{record::degraded, CallWire, OutcomeSink, Produced};
use crate::report::{message_page, CallEvidence, JudgeBytes, RenderedSample, Reporter};
use crate::scenarios::ScenarioId;

/// What the record states beside the call's wire facts: the case of its
/// class, the messages its tally holds when the record is written, the RFC
/// findings of a failed call's audit, `None` for none, and the acts drawn
/// and never sent.
pub(super) struct Producing {
    pub(super) tally: Arc<CallTally>,
    pub(super) case: String,
    pub(super) beside: Option<Beside>,
    pub(super) unsent: Vec<String>,
}

/// What the record write tells the reporter of the `id` call: whether it ran
/// recorded, its span, and, for a call classed when its record is written,
/// its class record.
pub(super) struct Telling {
    pub(super) reporter: Arc<Reporter>,
    pub(super) id: ScenarioId,
    pub(super) recorded: bool,
    pub(super) e2e: Duration,
    pub(super) deferred: Option<Deferred>,
    /// Where a one-call run is handed the final outcome.
    pub(super) settled: Option<SettledSlot>,
}

/// The class record of an accepted call held awaiting a final: its class
/// reads the wire facts its release settles ([`degraded`]).
pub(super) struct Deferred {
    pub(super) checkpoints: Vec<(&'static str, Duration)>,
    pub(super) accepted: bool,
}

/// What writes the call's outcome record into `sink` from `wire`'s facts as
/// they stand when it runs, the call ended at `ended_at_ms`, less the
/// failures the refusals `excused` names then explain ([`CallWire::excuse`]:
/// a no-op on facts the handover already excused).
/// A deferred call is classed and recorded with the reporter first, from
/// those facts. A call of a class other than `ok` that ran unrecorded leaves
/// a message sample in its bucket, up to the bucket's own cap of them: its
/// own ladder and its record ([`message_page`]). The write's outcome is the
/// call's final one.
pub(super) fn outcome_write(
    (sink, wire): (Option<Arc<OutcomeSink>>, Option<CallWire>),
    telling: Telling,
    outcome: CallOutcome,
    (ended_at_ms, producing): (i64, Producing),
    excused: impl FnOnce() -> Vec<LossRefusal> + Send + 'static,
) -> Write {
    Box::new(move || {
        let Telling { reporter, id, recorded, e2e, deferred, settled } = telling;
        let facts = wire.map(|wire| {
            wire.excuse(&excused());
            wire.facts()
        });
        let (mut outcome, mut case) = (outcome, producing.case);
        if let Some(d) = deferred {
            if let Some(facts) = &facts {
                outcome = degraded(outcome, facts);
            }
            if matches!(outcome, CallOutcome::Degraded { .. }) {
                case = outcome.case(None);
            }
            let evidence = CallEvidence { recorded: false, accepted: d.accepted, sample: None };
            reporter.record(id, &outcome, &case, e2e, &d.checkpoints, evidence);
        }
        let messages = producing.tally.snapshot();
        let record = match (sink, &facts) {
            (Some(sink), Some(facts)) => {
                let beside = producing.beside.map(Beside::standing).unwrap_or_default();
                let produced = Produced {
                    case: &case,
                    messages: &messages,
                    beside: &beside,
                    unsent: &producing.unsent,
                };
                crate::outcome::write_call(&sink, id, facts, &outcome, ended_at_ms, &produced)
            }
            _ => None,
        };
        let class = ResultClass::from(&outcome);
        if !recorded && !class.is_ok() && reporter.wants_message_sample(id, &class, &case) {
            let detail = outcome.detail();
            let page = message_page::Page {
                scenario: id,
                class: &class.label(),
                case: &case,
                detail: detail.as_deref(),
                arrows: &messages,
                record: record.as_ref(),
            };
            let html = Some(Arc::from(page.render()));
            let e2e_ms = e2e.as_secs_f64() * 1000.0;
            let sample = RenderedSample { html, detail, e2e_ms };
            reporter.store_message_sample(id, &class, &case, sample);
        }
        if let Some(slot) = settled {
            *slot.lock().unwrap() = Some(outcome.clone());
        }
        outcome
    })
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

/// What folds the call's messages into its scenario's ladder, of its final
/// outcome, once its traffic is over.
pub(super) fn ladder_fold(
    reporter: &Arc<Reporter>,
    id: ScenarioId,
    tally: &Arc<CallTally>,
) -> Fold {
    let (reporter, tally) = (reporter.clone(), tally.clone());
    Box::new(move |outcome| reporter.record_messages(id, tally.finish(), outcome))
}
