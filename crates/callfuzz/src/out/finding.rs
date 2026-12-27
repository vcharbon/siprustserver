//! One failed check as a `findings.jsonl` line, and its signature.

use serde::{Deserialize, Serialize};

use crate::rng::stable_hash;

/// Where a check reads its facts: the wire and the inputs the fuzzer
/// controls, or the inside of a system under test the lane manages. A lane
/// that runs an unmanaged system has no [`Section::SutInternal`] check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Section {
    BlackBox,
    SutInternal,
}

/// One failed check, whatever check found it: a call's, or the run's
/// (`seed` and `call_id` null). `run` and `sig` are the writer's; the rest is
/// the check's.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// The run's name, its directory's.
    #[serde(default)]
    pub run: String,
    /// The failure mode ([`signature`]), one across calls and runs.
    #[serde(default)]
    pub sig: String,
    /// The check that failed (`scenario`, `rfc_audit`, `reaped` …).
    pub check: String,
    /// The clause of the check that failed.
    pub clause: String,
    /// The call's shape, as the lane names it.
    pub shape: Option<String>,
    /// Where in the call it failed: the barrier or state it was in.
    pub phase: Option<String>,
    /// The step that failed: a party's goal, a message, a timer.
    pub step: Option<String>,
    /// The rule the clause cites (an RFC audit rule, an error kind).
    pub rule: Option<String>,
    pub expected: Option<String>,
    pub observed: Option<String>,
    /// When the call showed it, on the clock of the messages
    /// ([`super::Message::t_ms`]): the message at fault, or the end of a wait.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at_ms: Option<u64>,
    /// The call's seed ([`seed_text`]).
    pub seed: Option<String>,
    /// The call's key: the Call-ID its caller sent.
    pub call_id: Option<String>,
    /// What the call was drawn as.
    pub draw: Option<String>,
    /// The command printing the call's ladder.
    pub ladder: Option<String>,
    /// The command replaying the call alone.
    pub replay: Option<String>,
}

/// A seed as every output file spells it: `0x` and 16 hex digits.
pub fn seed_text(seed: u64) -> String {
    format!("{seed:#018x}")
}

/// A seed read back from its text: decimal, or hex after `0x` of any width.
pub fn parse_seed(text: &str) -> Option<u64> {
    match text.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    }
}

/// The clause of a wait that met nothing. Which party's wait gives up first
/// on one stalled call is chance, so a timeout's signature leaves its step
/// out ([`signature_step`]).
pub const TIMEOUT: &str = "timeout";

/// The signature of `f`: the stable hash of its check, clause, rule and
/// step ([`signature_step`]), each with its counters stripped
/// ([`strip_counters`]), as 16 hex digits. Two calls failing the same way
/// share it, whichever run they ran in; no per-call token (a tag, a seed, an
/// address) enters it.
pub fn signature(f: &Finding) -> String {
    let step = signature_step(f);
    let fields = [
        f.check.as_str(),
        f.clause.as_str(),
        f.rule.as_deref().unwrap_or(""),
        step.as_deref().unwrap_or(""),
    ];
    let key: Vec<String> = fields.iter().map(|s| strip_counters(s)).collect();
    format!("{:016x}", stable_hash(&key.join("\u{1f}")))
}

/// The step of `f` as its signature reads it, counters stripped: none for a
/// [`TIMEOUT`], whose step stays in its finding alone.
pub fn signature_step(f: &Finding) -> Option<String> {
    if strip_counters(&f.clause) == TIMEOUT {
        return None;
    }
    f.step.as_deref().map(strip_counters)
}

/// `s` without its counters: each `#` followed by digits loses both
/// (`alice:ring#0@early` → `alice:ring@early`).
pub fn strip_counters(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '#' && chars.peek().is_some_and(char::is_ascii_digit) {
            while chars.peek().is_some_and(char::is_ascii_digit) {
                chars.next();
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(step: &str, observed: &str) -> Finding {
        Finding {
            check: "scenario".into(),
            clause: "timeout".into(),
            step: Some(step.into()),
            observed: Some(observed.into()),
            ..Finding::default()
        }
    }

    fn wrong_status(step: &str) -> Finding {
        Finding { clause: "wrong_status".into(), ..finding(step, "") }
    }

    /// The step's counters and what was observed leave the signature alone;
    /// another step, clause or check is another signature.
    #[test]
    fn one_failure_mode_is_one_signature() {
        let sig = signature(&wrong_status("alice:ring#0@early"));
        let observed =
            Finding { observed: Some("tag=b7".into()), ..wrong_status("alice:ring#3@early") };
        assert_eq!(sig, signature(&observed));
        assert_eq!(sig.len(), 16);
        assert_ne!(sig, signature(&wrong_status("bob:ring#0@early")));
        assert_ne!(
            signature(&finding("alice:ring#0", "")),
            signature(&wrong_status("alice:ring#0"))
        );
        let check = Finding { check: "echo".into(), ..wrong_status("alice:ring#0@early") };
        assert_ne!(sig, signature(&check));
    }

    /// A timeout is one signature whichever party's wait gave up: its step
    /// stays in the finding, out of the hash.
    #[test]
    fn a_timeout_signs_without_its_step() {
        let alice = finding("alice:ring#0@early", "");
        let bob = finding("bob:bye#2@merged", "");
        assert_eq!(signature(&alice), signature(&bob));
        assert_eq!(signature_step(&alice), None);
        assert_eq!(signature_step(&wrong_status("bob:bye#2")).as_deref(), Some("bob:bye"));
        let other_rule = Finding { rule: Some("r".into()), ..bob };
        assert_ne!(signature(&alice), signature(&other_rule));
    }

    #[test]
    fn a_hash_sign_not_followed_by_digits_stays() {
        assert_eq!(strip_counters("a#b#12c#"), "a#bc#");
    }

    #[test]
    fn a_seed_reads_back_from_its_text_or_any_hex_or_decimal() {
        assert_eq!(seed_text(0xab), "0x00000000000000ab");
        assert_eq!(parse_seed(&seed_text(0xab)), Some(0xab));
        assert_eq!(parse_seed("0xab"), Some(0xab));
        assert_eq!(parse_seed("171"), Some(0xab));
        assert_eq!(parse_seed("0xzz"), None);
    }
}
