//! The heap bytes each finished call's judge state held once the call's
//! traffic was over, per scenario: the calls measured, the bytes summed per structure
//! and the largest call. An estimate by capacity
//! ([`scenario_harness::held`]), the memory a run holds per live call.

use std::collections::BTreeMap;

use super::Reporter;
use crate::scenarios::ScenarioId;

/// The heap bytes of one call's judge state, by structure; of a
/// [`JudgeTally`], their sums.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct JudgeBytes {
    /// The dialog judge of each of the call's UAs.
    pub dialogs: u64,
    /// The call's loss-fact store, its departures aside: the copies of the
    /// messages the loss model touched, the endpoints and the responses they
    /// took.
    pub loss_facts: u64,
    /// The departures the call's loss-fact store keeps.
    pub departures: u64,
    /// The facts the call's outcome record states.
    pub call_wire: u64,
}

impl JudgeBytes {
    /// Every structure's bytes, under its `state` label, in the catalogue's
    /// order.
    pub fn parts(&self) -> [(&'static str, u64); 4] {
        [
            ("dialogs", self.dialogs),
            ("loss_facts", self.loss_facts),
            ("departures", self.departures),
            ("call_wire", self.call_wire),
        ]
    }

    /// The bytes of all structures.
    pub fn total(&self) -> u64 {
        self.parts().iter().map(|(_, n)| n).sum()
    }

    fn add(&mut self, other: &JudgeBytes) {
        self.dialogs += other.dialogs;
        self.loss_facts += other.loss_facts;
        self.departures += other.departures;
        self.call_wire += other.call_wire;
    }
}

/// The judge state of one scenario's finished calls.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct JudgeTally {
    /// The calls measured.
    pub calls: u64,
    /// Their bytes, summed per structure.
    pub sum: JudgeBytes,
    /// The largest one call's [`JudgeBytes::total`].
    pub max: u64,
}

impl JudgeTally {
    /// The mean bytes of a call, all structures; 0 before the first call.
    pub fn mean(&self) -> f64 {
        match self.calls {
            0 => 0.0,
            n => self.sum.total() as f64 / n as f64,
        }
    }
}

/// The tallies of a run, per scenario.
pub(super) type JudgeTallies = BTreeMap<ScenarioId, JudgeTally>;

impl Reporter {
    /// Fold the judge state one finished `scenario` call held into its tally.
    pub fn record_judge_bytes(&self, scenario: ScenarioId, held: JudgeBytes) {
        let mut g = self.inner.lock().unwrap();
        let tally = g.judge.entry(scenario).or_default();
        tally.calls += 1;
        tally.sum.add(&held);
        tally.max = tally.max.max(held.total());
    }

    /// The judge state `scenario`'s finished calls held so far.
    pub fn judge_tally(&self, scenario: ScenarioId) -> JudgeTally {
        self.inner.lock().unwrap().judge.get(scenario).copied().unwrap_or_default()
    }
}

#[cfg(test)]
#[path = "judge_tests.rs"]
mod tests;
