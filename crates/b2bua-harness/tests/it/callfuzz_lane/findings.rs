//! What each net of a fuzzed call found, as the run's findings
//! ([`callfuzz::out::Finding`]): the scenario's failure, the caller's identity,
//! the refusals no peer gave, the echo cap, the switch of destination and the
//! model invariants on the call itself, then the reap and the RFC audit when
//! it finishes, and the 18x relayed on its wire. The check names and their
//! sections are [`CHECKS`].

use b2bua_harness::model_gate::Head;
use callfuzz::out::{Finding, Section, TIMEOUT};
use callfuzz::relayed_18x::RELAYED_18X;
use callfuzz::switched::SWITCHED;
use scenario_harness::actor::FailedAt;
use scenario_harness::StepError;

use super::identity::Mismatch;
use super::unrelayed::Unrelayed;

/// The accepted ending: the scenario ran to an ending its call accepts.
pub(super) const SCENARIO: &str = "scenario";
/// Every leg carries the caller's identity ([`super::identity::kept`]).
pub(super) const IDENTITY: &str = "identity";
/// No in-dialog request of a party refused in its peer's place
/// ([`super::unrelayed::refused`]).
pub(super) const RELAY: &str = "relay";
/// The B2BUA never draws an echo peer's copies past the cap.
pub(super) const ECHO: &str = "echo";
/// The RFC audit and the UAs' dialog tables over the finished call's wire.
pub(super) const RFC_AUDIT: &str = "rfc_audit";
/// No model invariant a SUT turn broke.
pub(super) const MODEL: &str = "model";
/// Every call, lock, timer and limiter hold released once the call ends.
pub(super) const REAPED: &str = "reaped";

/// Every check of a call, in the order it runs, with its section.
pub(super) const CHECKS: [(Section, &str); 9] = [
    (Section::BlackBox, SCENARIO),
    (Section::BlackBox, IDENTITY),
    (Section::BlackBox, RELAY),
    (Section::BlackBox, ECHO),
    (Section::BlackBox, SWITCHED),
    (Section::SutInternal, MODEL),
    (Section::SutInternal, REAPED),
    (Section::BlackBox, RFC_AUDIT),
    (Section::BlackBox, RELAYED_18X),
];

/// The findings a call's nets fail it with: the payload of its panic.
pub(super) struct CallFailure(pub(super) Vec<Finding>);

/// A finding of `check` on `clause`; the call's facts are the caller's.
fn finding(check: &str, clause: &str) -> Finding {
    Finding { check: check.into(), clause: clause.into(), ..Finding::default() }
}

/// The scenario's failure at `at` for `cause`, the gating RFC rules of its
/// wire (`audit`, empty for none) after what it observed.
pub(super) fn scenario(at: &FailedAt, cause: &StepError, audit: &str) -> Finding {
    let (clause, rule, expected, observed) = step_error(cause);
    let step = match at.goal {
        Some((kind, index)) => format!("{}:{kind}#{index}", at.who),
        None => at.who.to_string(),
    };
    Finding {
        phase: Some(at.barrier.to_string()),
        step: Some(step),
        rule,
        expected,
        observed: Some(format!("{}{audit}", observed.unwrap_or_default())),
        ..finding(SCENARIO, clause)
    }
}

/// The clause, rule, expected and observed of a step's error.
fn step_error(cause: &StepError) -> (&'static str, Option<String>, Option<String>, Option<String>) {
    match cause {
        StepError::Timeout { who, after, awaited } => {
            let within = after.map(|d| format!(" within {} ms", d.as_millis())).unwrap_or_default();
            let observed = format!("{who} met nothing{within}");
            (TIMEOUT, None, Some(awaited.clone()), Some(observed))
        }
        StepError::QueueClosed { who } => ("queue_closed", None, None, Some(who.clone())),
        StepError::Unparseable { who, detail } => {
            ("unparseable", None, None, Some(format!("{who}: {detail}")))
        }
        StepError::WrongStatus { who, expected, got, reason } => {
            let observed = format!("{who} got {got} {reason}");
            ("wrong_status", None, Some(expected.to_string()), Some(observed))
        }
        StepError::WrongMethod { who, expected, got } => {
            ("wrong_method", None, Some(expected.clone()), Some(format!("{who} got {got}")))
        }
        StepError::UnexpectedKind { who, detail } => {
            ("unexpected_kind", None, None, Some(format!("{who}: {detail}")))
        }
        StepError::Transport { who, detail } => {
            ("transport", None, None, Some(format!("{who}: {detail}")))
        }
        StepError::Dialog { who, verdict } => {
            ("dialog", Some(verdict.rule().to_string()), None, Some(format!("{who}: {verdict}")))
        }
    }
}

/// A field a leg did not carry as the caller stated it.
pub(super) fn identity(m: Mismatch) -> Finding {
    Finding { expected: Some(m.stated), observed: Some(m.carried), ..finding(IDENTITY, m.field) }
}

/// An in-dialog request of `party` the B2BUA refused of its own accord.
pub(super) fn unrelayed(party: &str, u: &Unrelayed) -> Finding {
    Finding {
        step: Some(party.into()),
        rule: Some(u.method.clone()),
        expected: Some("the peer's own final".into()),
        observed: Some(format!("{party}'s in-dialog {} drew {} from the B2BUA", u.method, u.code)),
        ..finding(RELAY, "dialog_request")
    }
}

/// The B2BUA looping with the echo peer `party` past the cap on `message`.
pub(super) fn echo(party: &str, message: String) -> Finding {
    Finding { step: Some(party.into()), observed: Some(message), ..finding(ECHO, "cap") }
}

/// A model invariant's violation, from its head line ([`Head`]): its name
/// the clause, its detail observed. The turn is the phase, out of the
/// signature: its label may name the call.
pub(super) fn model(head: &str) -> Finding {
    let Head { name, turn, detail } = Head::read(head);
    let phase = turn.map(|turn| format!("after {turn}"));
    Finding { phase, observed: Some(detail), ..finding(MODEL, &name) }
}

/// A panic the reap check raised, by its first line.
pub(super) fn reaped(message: &str) -> Finding {
    Finding { observed: Some(first_line(message)), ..finding(REAPED, "fully_reaped") }
}

/// A panic the finished call's audit raised, by its first line: the RFC
/// audit's rule, a UA's dialog rule, a dead waiver, or a cause the SUT met.
pub(super) fn audit(message: &str) -> Finding {
    let head = first_line(message);
    let clause = if head.contains("RFC audit rule ") {
        "rfc"
    } else if head.contains("dialog rule ") {
        "dialog"
    } else if head.contains("declared audit waiver") {
        "dead_waiver"
    } else {
        "cause"
    };
    let rule = head.split_once("rule ").and_then(|(_, r)| r.split_whitespace().next());
    Finding {
        rule: rule.map(str::to_string),
        observed: Some(head.clone()),
        ..finding(RFC_AUDIT, clause)
    }
}

/// A panic the call's own run raised outside its nets: its site the rule
/// ([`scenario_harness::panic_site`]), its message's first line observed.
pub(super) fn panicked(message: &str, site: Option<String>) -> Finding {
    Finding { rule: site, observed: Some(first_line(message)), ..finding(SCENARIO, "panic") }
}

fn first_line(message: &str) -> String {
    message.lines().next().unwrap_or_default().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A model head reads as the invariant's name, the turn it followed and
    /// its detail; a defect's as its name and detail.
    #[test]
    fn a_model_head_names_its_invariant_and_turn() {
        let f = model("model invariant one_final violated after relay INVITE: two finals on b1");
        let facts = (f.clause.as_str(), f.phase.as_deref(), f.observed.as_deref());
        assert_eq!(facts, ("one_final", Some("after relay INVITE"), Some("two finals on b1")));
        let d = model("model defect lost_timer: no timer for leg 2");
        assert_eq!((d.clause.as_str(), d.phase), ("lost_timer", None));
        assert_eq!(model("something else").clause, "violation");
    }

    /// The audit's panic names its rule and kind; a dead waiver its kind.
    #[test]
    fn an_audit_panic_names_its_rule() {
        let f = audit(
            "red because RFC audit rule cseq.monotonic fired (charged to b) at message #3\nmore",
        );
        assert_eq!((f.clause.as_str(), f.rule.as_deref()), ("rfc", Some("cseq.monotonic")));
        let d = audit("red because dialog rule dialog.unknown fired on bob: BYE");
        assert_eq!((d.clause.as_str(), d.rule.as_deref()), ("dialog", Some("dialog.unknown")));
        assert_eq!(
            audit("[x] declared audit waiver(s) that matched no finding").clause,
            "dead_waiver"
        );
    }

    /// A scenario failure's step is the party and goal, its counter kept for
    /// the signature to strip; the barrier is the phase.
    #[test]
    fn a_scenario_failure_names_its_step_and_phase() {
        let at = FailedAt { who: "alice", goal: Some(("ring", 2)), barrier: "early" };
        let cause = StepError::WrongStatus {
            who: "alice".into(),
            expected: 200,
            got: 486,
            reason: "Busy Here".into(),
        };
        let f = scenario(&at, &cause, "; raw audit: r charged=b");
        let facts =
            (f.clause.as_str(), f.step.as_deref(), f.phase.as_deref(), f.expected.as_deref());
        assert_eq!(facts, ("wrong_status", Some("alice:ring#2"), Some("early"), Some("200")));
        assert_eq!(f.observed.as_deref(), Some("alice got 486 Busy Here; raw audit: r charged=b"));
    }
}
