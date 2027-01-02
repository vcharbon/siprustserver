//! The **run verdict**: what the run decided, and — where it failed — enough to
//! diagnose it without re-running.
//!
//! Every failure names its site. An expect failure states the step, the leg,
//! what the step gated on and what arrived instead; a settle failure states what
//! was still open when the budget ran out; a plan failure states every
//! compilation refusal. Nothing is downgraded to a warning to make a run pass,
//! and a run that did not fully settle is a FAILURE, always.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::known_bug::KnownBug;
use crate::scoping::CheckClass;
use crate::violation::RfcRule;

mod abandoned;
mod failure;

pub use abandoned::{Abandoned, CloseAct, CloseOwed};
pub use failure::{Arrived, Failure, GatedOn};

/// What the interpreter decided, from `failures` alone. The cell's own pass is
/// its run's `campaign.json`: lane rules that name every failure pass a cell
/// whose verdict failed, and an RFC finding or a difference from the capture
/// no rule accepts (`confrontation.ndjson`) can fail one whose verdict held.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum VerdictStatus {
    /// Every step ran, the run settled, and every postcondition held.
    Ok,
    /// At least one failure. The failures say which.
    Failed,
}

/// One RFC violation the document declares, as the verdict lists it.
///
/// A scripted peer's entry states what that party broke in the source: it is
/// listed and gates nothing itself, and the RFC audit cancels the run's finding
/// of the same violation on the same transaction against it (`rfc.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct ViolationNote {
    /// The rule broken.
    #[schemars(with = "crate::violation::RuleToken")]
    pub rule: RfcRule,
    /// The flow step whose message breaks it.
    pub step: String,
    /// Who emits it: an actor, or `sut`.
    pub emitter: String,
    /// Whether the run's status turns on it. False for every scripted peer,
    /// and for a `sut` entry that relays one.
    pub gating: bool,
    /// The step of the scripted party's entry a `sut` entry carries on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relays: Option<String>,
}

/// One classified check that did not hold and did not gate.
///
/// The check IS evaluated — a downgrade is not a skip — and its finding lands
/// here instead of in `failures`, so the run's status stays a statement about
/// gating checks alone and the reader still sees what the other lane's
/// vocabulary would have said.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct Informative {
    /// Which vocabulary the check reads.
    pub class: CheckClass,
    /// What it found.
    pub finding: Failure,
}

/// One check a lane's declared known bug stood down.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct Waived {
    /// The lane-declared defect that stood the gate down.
    pub bug: KnownBug,
    /// What the check found, evaluated exactly as a gating one is.
    pub finding: Failure,
}

/// One leg claimed by arrival order in place of a `ruri-pos` claim no number
/// could bind: the Request-URI user the system dialled it at, against the user
/// the document holds for its callee identity (what the capture showed that
/// leg receive). Two users that differ also fail the run
/// ([`Failure::DialledUserDiffers`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct ArrivalClaim {
    /// The leg the INVITE was given to.
    pub leg: String,
    /// The callee identity the leg's attempt dials.
    pub identity: String,
    /// The identity's observed user, read as a Request-URI user part reads.
    pub captured: String,
    /// The Request-URI user part of the INVITE the leg took.
    pub dialled: String,
}

impl ArrivalClaim {
    /// Whether the system dialled the user the capture shows.
    pub fn agrees(&self) -> bool {
        self.captured == self.dialled
    }
}

/// Which side paced a retransmission ladder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LadderSide {
    /// The scripted peer paced this ladder itself, so its count holds by
    /// construction and a difference is the run's own defect.
    Send,
    /// The SUT paced it and this side only counted the arrivals, on its own T1
    /// rather than the one the document's count was read off.
    Expect,
}

/// One step's retransmission ladder, declared against observed: a `send`'s is
/// what the peer emitted, an `expect`'s what came back byte-identical to the
/// datagram the step matched. Listed whether it held or not; an `expect` of a
/// paced class is held to `rfc_rungs`, not to `declared`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct RetransmitNote {
    /// The step whose message is repeated.
    pub step: String,
    /// The leg it rides.
    pub leg: String,
    /// Which side paced the ladder this note counts.
    pub side: LadderSide,
    /// What the document states, beyond the first message.
    pub declared: u32,
    /// What the run saw, beyond the first message.
    pub observed: u32,
    /// The document's own gaps for this step; empty where it stated none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub intervals_ms: Vec<u64>,
    /// The claimed datagram to the closer that ended the ladder; absent where
    /// nothing closed it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dwell_us: Option<u64>,
    /// The rungs an RFC-paced ladder puts inside the ladder's window — the
    /// dwell, or the run itself where nothing closed it. Absent where the class
    /// rides no timer of its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rfc_rungs: Option<u32>,
}

/// One request a party of an authored document sent again by its own timers:
/// the system left it unanswered past the first of them, whatever it
/// answered since. It gates nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct RequestCopies {
    /// The step that sent the request.
    pub step: String,
    /// The leg it was sent on.
    pub leg: String,
    /// The copies sent before its final, or in all where none came.
    pub copies: u32,
}

/// One timer-anchored dwell, declared against observed.
///
/// Every `timer_linked` expect the run completed is listed, whether the run
/// measured the declared value exactly or the tolerance absorbed a difference:
/// a window that hides what it swallowed is a window nobody can audit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct TimingNote {
    /// The `expect` of what the timer makes the system send.
    pub step: String,
    /// The leg it arrived on.
    pub leg: String,
    /// What the document states the system's timer measures.
    pub declared_ms: u64,
    /// What this run measured between the dwell's anchor and the arrival.
    pub observed_ms: u64,
    /// Observed minus declared: negative fired early, positive fired late.
    pub delta_ms: i64,
    /// The ± window this run stated it would accept.
    pub tolerance_ms: u64,
}

/// The run's verdict, as `verdict.json` in the run bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct RunVerdict {
    /// The document's case id.
    pub case: String,
    /// The lane it ran on.
    pub lane: String,
    /// `failed` once `failures` holds one, `ok` otherwise.
    pub status: VerdictStatus,
    /// Every failure, in the order the run found them. A run goes on past the
    /// failures it can, so the first is the one to read and a later one may
    /// only follow from it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failures: Vec<Failure>,
    /// The step of the first failure that names one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_step: Option<String>,
    /// `alt` node id → the branch that ran, for every alt the run committed.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub branches: std::collections::BTreeMap<String, String>,
    /// Flow steps that completed, in completion order: what ran, whatever the
    /// verdict.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub completed_steps: Vec<String>,
    /// Expect steps released without arriving because they were `optional`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub released_optional: Vec<String>,
    /// Required expect steps a final on their own transaction retired: the
    /// status it carried was charged on them, and no other rides that
    /// transaction again (RFC 3261 §17.1.3).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retired: Vec<String>,
    /// The RFC violations the document declares, each with whether it gates.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rfc_violations: Vec<ViolationNote>,
    /// The script a run that could not go on ended, and the generic close that
    /// terminated its call instead. Absent on every run that followed
    /// its flow to the end, whatever its verdict.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub abandoned: Option<Abandoned>,
    /// Checks on the origin platform's own vocabulary that did not hold on a
    /// lane where they do not gate. Never a failure: each says what the origin
    /// lane would have found.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub informative: Vec<Informative>,
    /// Gates the LANE stood down for, each naming the known bug it declared
    /// (`RunConfig.known_bugs`). The datagram matched and the run went on; the
    /// status above is computed from `failures` alone. A run that waived
    /// nothing carries none, so a reader can tell a clean match from a match
    /// bought by a waiver.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub waived: Vec<Waived>,
    /// The retransmission ladders the document declares, declared against
    /// observed. A step that declares none is absent from this list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retransmits: Vec<RetransmitNote>,
    /// The requests the run sent again while the system left them without a
    /// final, in the order sent. A run answered in time carries none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub request_copies: Vec<RequestCopies>,
    /// The timer-anchored dwells the run measured, declared against observed
    ///. A document that declares none is absent from this list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub timings: Vec<TimingNote>,
    /// Every leg claimed by arrival order in place of its position claim, in
    /// the order the claims happened. A run that claimed none carries none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arrival_claims: Vec<ArrivalClaim>,
    /// What the lane states about how it ran the case, by name (which service
    /// answered it, and why), so a sweep can count it. Echoed, never
    /// interpreted; the status above is computed from `failures` alone.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub lane_facts: std::collections::BTreeMap<String, String>,
}

impl RunVerdict {
    /// A verdict for a run that produced no failure.
    pub fn ok(case: impl Into<String>, lane: impl Into<String>) -> Self {
        RunVerdict {
            case: case.into(),
            lane: lane.into(),
            status: VerdictStatus::Ok,
            failures: Vec::new(),
            failed_step: None,
            branches: std::collections::BTreeMap::new(),
            completed_steps: Vec::new(),
            released_optional: Vec::new(),
            retired: Vec::new(),
            rfc_violations: Vec::new(),
            abandoned: None,
            informative: Vec::new(),
            waived: Vec::new(),
            retransmits: Vec::new(),
            request_copies: Vec::new(),
            timings: Vec::new(),
            arrival_claims: Vec::new(),
            lane_facts: std::collections::BTreeMap::new(),
        }
    }

    /// List a declared violation. A scripted peer's, and the system under
    /// test's relaying one, are recorded and nothing else here — the RFC audit
    /// reads them as cancellations; the system under test's own also fails the
    /// run, because it gates.
    pub fn note_violation(&mut self, violation: &crate::violation::RfcViolation) {
        let gating = violation.gates();
        self.rfc_violations.push(ViolationNote {
            rule: violation.rule,
            step: violation.step.clone(),
            emitter: violation.emitter.clone(),
            gating,
            relays: violation.relays.clone(),
        });
        if gating {
            self.fail(Failure::RfcViolationUnverified {
                rule: violation.rule,
                step: violation.step.clone(),
                emitter: violation.emitter.clone(),
            });
        }
    }

    /// Add a failure; the verdict is failed from the first one, and the first
    /// failure that names a step names the run's.
    pub fn fail(&mut self, failure: Failure) {
        self.status = VerdictStatus::Failed;
        if self.failed_step.is_none() {
            self.failed_step = failure.step().map(str::to_string);
        }
        self.failures.push(failure);
    }

    /// Whether the run PASSED: green, with no open failure.
    pub fn passed(&self) -> bool {
        self.status == VerdictStatus::Ok && self.failures.is_empty()
    }
}

#[cfg(test)]
mod tests;
