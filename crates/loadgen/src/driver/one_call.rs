//! One call of a driver's mix run to its end, what it left read back from
//! memory: the entry a test of a single call's verdict drives.

use std::sync::{Arc, Mutex};

use rfc_rules::loss::LossFacts;
use serde_json::Value;
use sip_net_testkit::RfcFinding;

use super::{run_one, Driver};
use crate::class::CallOutcome;
use crate::outcome::OutcomeSink;

/// What one call left once settled and released.
pub struct OneCall {
    /// The call's final outcome, the one the reporter classed.
    pub outcome: CallOutcome,
    /// Its `call-outcome.v1` record; `None` for a call that wrote none.
    pub record: Option<Value>,
    /// The RFC findings its audit kept; none for a clean or unaudited call.
    pub findings: Vec<RfcFinding>,
    /// Its loss facts once its traffic was over, read before its store was
    /// freed.
    pub losses: LossViews,
}

/// One call's loss facts as its two providers state them (ADR-0071 §4).
#[derive(Debug, Clone, Default)]
pub struct LossViews {
    /// As the call's loss-fact store states them.
    pub store: LossFacts,
    /// As the call's recording states them; `None` for a call not sampled.
    pub recording: Option<LossFacts>,
}

/// Where a call's settlement hands its [`LossViews`].
pub(crate) type LossViewsSlot = Arc<Mutex<Option<LossViews>>>;

/// Where a call's record write hands its final outcome.
pub(crate) type SettledSlot = Arc<Mutex<Option<CallOutcome>>>;

impl Driver {
    /// Run the first call the driver's seed picks from its mix, its outcome
    /// record held in memory (run `one-call`, stream `main`), and wait for
    /// its release. The in-memory sink replaces any sink set with
    /// [`with_outcomes`](Self::with_outcomes), which then receives nothing.
    /// The rate and the duration are not read. A panic of the call resumes
    /// here.
    pub async fn one_call(mut self) -> OneCall {
        let sink = Arc::new(OutcomeSink::in_memory("one-call", "loadgen", "main"));
        self.run.outcomes = Some(sink.clone());
        let views = LossViewsSlot::default();
        self.run.loss_views = Some(views.clone());
        let settled = SettledSlot::default();
        self.run.settled = Some(settled.clone());
        let mut rng = self.run.seed;
        let entry = self.pick(&mut rng).clone();
        sink.offered(entry.id);
        let permit = match self.sem.clone().acquire_owned().await {
            Ok(permit) => permit,
            Err(closed) => unreachable!("the driver never closes its semaphore: {closed}"),
        };
        let tuning = self.tuning_for(entry.id);
        let call = run_one(entry, Arc::new(self.run.clone()), tuning, permit);
        let outcome = match tokio::spawn(call).await {
            Ok(outcome) => outcome,
            Err(e) => std::panic::resume_unwind(e.into_panic()),
        };
        self.drain().await;
        let outcome = settled.lock().unwrap().take().unwrap_or(outcome);
        let findings = match &outcome {
            CallOutcome::RfcAuditFail(findings) => findings.clone(),
            _ => Vec::new(),
        };
        let losses = views.lock().unwrap().take().unwrap_or_default();
        OneCall { outcome, record: sink.held_records().pop(), findings, losses }
    }
}
