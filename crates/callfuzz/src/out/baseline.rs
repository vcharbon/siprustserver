//! A run's failure modes against a baseline run's: the signatures the
//! baseline did not meet.

use std::collections::BTreeSet;

use super::verdict::{Signature, Verdict};

/// The signatures of `run` that `baseline` lacks, in `run`'s order.
pub fn new_against<'a>(run: &'a Verdict, baseline: &Verdict) -> Vec<&'a Signature> {
    let known: BTreeSet<&str> = baseline.signatures.iter().map(|s| s.sig.as_str()).collect();
    run.signatures.iter().filter(|s| !known.contains(s.sig.as_str())).collect()
}

/// One signature as a tab-separated row: sig, findings, calls, check,
/// clause, rule, step.
pub fn row(s: &Signature) -> String {
    format!(
        "{}\t{}\t{}\t{}\t{}\t{}\t{}",
        s.sig,
        s.findings,
        s.calls,
        s.check,
        s.clause,
        s.rule.as_deref().unwrap_or("-"),
        s.step.as_deref().unwrap_or("-")
    )
}
