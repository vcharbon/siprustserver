//! A finished call's outcome as the report classes it: its Load body's
//! verdict, the RFC audit of an accepted one, then the checks of its attached
//! case over its recording.

use std::net::SocketAddr;

use scenario_harness::actor::ScenarioVerdict;
use scenario_harness::{echo, AgentBinder, CheckNote, WaiverScope};
use sip_net_testkit::RfcFinding;

use super::CallCase;
use crate::class::{CallOutcome, Panicked};
use crate::ctx::CallCtx;
use crate::report::Reporter;
use crate::scenarios::ScenarioId;

/// What the audit, the checks and the reporter's record read of a finished
/// call.
pub(super) struct Audit<'a> {
    pub(super) id: ScenarioId,
    pub(super) binder: &'a AgentBinder,
    pub(super) ctx: &'a CallCtx,
    pub(super) reporter: &'a Reporter,
}

/// What the audit of a failed call found at its failure, and what reads the
/// call's recording again once its release is over.
pub(super) struct Beside {
    pub(super) found: Vec<RfcFinding>,
    pub(super) binder: AgentBinder,
    pub(super) waivers: Vec<WaiverScope>,
}

impl Beside {
    /// The findings that still stand now ([`standing`]): an ACK owed at the
    /// failure and taken during the release leaves none (RFC 3261 §17.1.1.3,
    /// §13.2.2.4).
    pub(super) fn standing(self) -> Vec<RfcFinding> {
        standing(self.found, &self.binder.rfc_findings(&self.waivers).findings)
    }
}

/// Those of `found`, at a call's failure, that `now`, after its release,
/// still holds: the same rule charging the same party on the same lane. One
/// of `now` alone came after the failure, which it does not explain.
fn standing(mut found: Vec<RfcFinding>, now: &[RfcFinding]) -> Vec<RfcFinding> {
    let same = |a: &RfcFinding, b: &RfcFinding| {
        (&a.rule, &a.lane, &a.charged) == (&b.rule, &b.lane, &b.charged)
    };
    found.retain(|f| now.iter().any(|n| same(n, f)));
    found
}

/// The waivers a call's audit applies: its attached case's lowered
/// `allowViolations`, the scopes its body declared, then those of the parties
/// its network made echo peers, the run's unused-waiver tally folding each by
/// its scope.
pub(super) fn merged_waivers(
    case: Option<&CallCase>,
    plan: Vec<WaiverScope>,
    echo_parties: &[String],
) -> Vec<WaiverScope> {
    let mut merged: Vec<WaiverScope> = case.map(|c| c.case.waivers().to_vec()).unwrap_or_default();
    merged.extend(plan);
    merged.extend(echo_parties.iter().flat_map(|party| echo::waivers(party)));
    merged
}

/// The body's `result` as an outcome, and whether it
/// ended on an accepted branch; an accepted one is audited (ADR-0024 §6):
/// the call's RFC findings, less those its caller's loss notes explain and
/// those `waivers` cover (the attached case's `allowViolations`, then the
/// body's declared scopes), make it [`CallOutcome::RfcAuditFail`]. A failed
/// call is audited too, and its findings come back beside it: they explain
/// the failure and never change its class. The waivers an audit used, on an
/// accepted or a failed call, fold into the run's tally.
pub(super) fn audited(
    result: Result<ScenarioVerdict, Panicked>,
    waivers: &[WaiverScope],
    a: &Audit<'_>,
) -> (CallOutcome, bool, Vec<RfcFinding>) {
    let outcome = match result {
        Ok(verdict) => CallOutcome::from(verdict),
        Err(panicked) => CallOutcome::Panic(panicked),
    };
    let accepted = outcome.is_checkable();
    let findings = match outcome {
        CallOutcome::Rejected(_) => Vec::new(),
        _ => {
            let wo = a.binder.rfc_findings(waivers);
            a.reporter.record_waiver_use(a.id, waivers, &wo.used);
            wo.findings
        }
    };
    match accepted {
        true => (outcome.audited(|| findings), true, Vec::new()),
        false => (outcome, false, findings),
    }
}

/// `outcome` after `case`'s checks, with each check's note for the sample
/// page. The checks judge a recorded call whose outcome is checkable: their
/// pass or fail folds into the run's check tally, and a failed one makes the
/// call [`CallOutcome::CheckFail`]. Any other call keeps its outcome.
pub(super) fn checked(
    outcome: CallOutcome,
    case: Option<&CallCase>,
    a: &Audit<'_>,
    via: SocketAddr,
) -> (CallOutcome, Vec<CheckNote>) {
    let verdicts: Vec<e2e_model::CheckVerdict> = match case {
        Some(c) if outcome.is_checkable() && a.binder.is_recording() && c.case.has_checks() => {
            let (entries, anchors) = (a.binder.recorded_entries(), a.ctx.take_anchors());
            c.case.evaluate(&entries, &anchors, &c.input, via)
        }
        _ => Vec::new(),
    };
    if !verdicts.is_empty() {
        a.reporter.record_checks(a.id, verdicts.iter().all(|v| v.passed));
    }
    let notes = verdicts
        .iter()
        .map(|v| CheckNote {
            name: format!("check {} {}", v.on, v.field),
            detail: v.detail.clone(),
            passed: v.passed,
        })
        .collect();
    let failed: Vec<e2e_model::CheckVerdict> = verdicts.into_iter().filter(|v| !v.passed).collect();
    match failed.is_empty() {
        true => (outcome, notes),
        false => (CallOutcome::CheckFail(failed), notes),
    }
}

/// A caught panic's message, best-effort.
#[cfg(test)]
#[path = "verdict_tests.rs"]
mod tests;
