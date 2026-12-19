//! The run's RFC-audit waivers: the scoped [`WaiverScope`]s a test declares
//! for a deliberate non-compliance of a simulated party.

use super::super::run_guards::sut_addrs;
use super::super::waiver::{WaiverScope, WaiverState};
use super::Harness;

impl Harness {
    /// Allow a single RFC rule to be violated on this run WITHOUT failing the
    /// hard gate — the **only** sanctioned way to deactivate a rule in a test.
    ///
    /// Reserve this for a deliberate non-compliance fixture, where Alice/Bob
    /// intentionally emit non-conforming SIP to exercise the SUT's reject /
    /// error path (e.g. an out-of-dialog BYE to drive a 481). The `justification`
    /// is mandatory and logged.
    ///
    /// `rule` is the rule's `name()` (e.g. `"no-bye-outside-or-early-dialog"`). The
    /// finding is still recorded (advisory) so the report shows what was waived.
    ///
    /// This is the COARSE form, reimplemented over the scoped machinery: it
    /// waives the rule for any SIMULATED party and message and does not error
    /// if it happens to filter nothing (a conditional waiver). It never covers a
    /// finding charged to the SUT: an accepted SUT deviation is waived with
    /// [`waive`](Self::waive) and `.on_party(<the SUT's lane name>)`, and is
    /// counted on the report
    /// ([`RunReport::waived_sut_findings`](crate::run::RunReport::waived_sut_findings)).
    pub fn allow_violation(&self, rule: impl Into<String>, justification: impl Into<String>) {
        self.waive(WaiverScope::rule(rule, justification).conditional());
    }

    /// Register a scoped RFC-audit [`WaiverScope`] — waive exactly this named
    /// violation on the chosen emitting party / message position; every other
    /// finding (and the SAME rule on any other party) stays gated. A declared
    /// waiver that filters nothing is an error at [`finish`](Self::finish)
    /// unless it is [`conditional`](WaiverScope::conditional). The `justification`
    /// is logged. A cut waiver's bound is derived here from the transaction it
    /// names ([`WaiverScope::cut_until_answered`]).
    pub fn waive(&self, scope: WaiverScope) {
        let scope = match scope.opened_by {
            Some(_) => scope.bounded(&self.wire_entries(), &sut_addrs(&self.recorder)),
            None => scope,
        };
        eprintln!(
            "[harness] waive '{}'{}{} on '{}': {}",
            scope.rule,
            scope.party.as_ref().map(|p| format!(" party={p}")).unwrap_or_default(),
            scope.position.map(|p| format!(" @{p}")).unwrap_or_default(),
            self.name,
            scope.justification,
        );
        if scope.rule.starts_with("dialog-") {
            self.dialog_opt_ins.lock().unwrap().push(scope.clone());
        }
        self.waivers.borrow_mut().push(WaiverState::new(scope));
    }
}
