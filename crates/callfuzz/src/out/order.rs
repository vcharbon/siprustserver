//! The findings of one call in the order the call showed them: the first is
//! what a reader looks at, the later ones may follow from it.

use std::collections::BTreeMap;

use super::finding::Finding;
use super::record::ENDING;
use super::verdict::call_of;

/// One call's findings, the first shown first.
#[derive(Debug, Clone)]
pub struct Ordered<'a> {
    pub findings: Vec<&'a Finding>,
    /// Whether [`Finding::at_ms`] tells which came first. The dated ones lead
    /// the others otherwise, which keep the order of their checks.
    pub known: bool,
}

/// The findings of each call of `findings`, by the call each names. An
/// undated [`ENDING`] is what the call came to: last.
pub fn by_call(findings: &[Finding]) -> BTreeMap<&str, Ordered<'_>> {
    grouped(findings, call_of)
}

/// [`by_call`] for calls of one seed: by the Call-ID each finding names.
pub fn by_call_id(findings: &[Finding]) -> BTreeMap<&str, Ordered<'_>> {
    grouped(findings, |f| f.call_id.as_deref())
}

fn grouped(
    findings: &[Finding],
    name: fn(&Finding) -> Option<&str>,
) -> BTreeMap<&str, Ordered<'_>> {
    let mut calls: BTreeMap<&str, Vec<&Finding>> = BTreeMap::new();
    for f in findings {
        if let Some(call) = name(f) {
            calls.entry(call).or_default().push(f);
        }
    }
    calls.into_iter().map(|(call, findings)| (call, ordered(findings))).collect()
}

fn ordered(mut findings: Vec<&Finding>) -> Ordered<'_> {
    let ending = |f: &Finding| f.clause == ENDING;
    let undated = findings.iter().filter(|f| f.at_ms.is_none() && !ending(f)).count();
    let dated = findings.iter().filter(|f| f.at_ms.is_some()).count();
    findings.sort_by_key(|f| (f.at_ms.unwrap_or(u64::MAX), ending(f)));
    Ordered { findings, known: undated == 0 || (undated == 1 && dated == 0) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(clause: &str, at_ms: Option<u64>) -> Finding {
        Finding { clause: clause.into(), at_ms, seed: Some("0x1".into()), ..Finding::default() }
    }

    fn order(findings: &[Finding]) -> (Vec<&str>, bool) {
        let calls = by_call(findings);
        let call = &calls["0x1"];
        (call.findings.iter().map(|f| f.clause.as_str()).collect(), call.known)
    }

    /// The instants order a call's findings, its undated ending last; an
    /// undated finding beside another leaves the order untold.
    #[test]
    fn the_first_a_call_showed_leads() {
        let dated = [finding(ENDING, None), finding("late", Some(9)), finding("early", Some(3))];
        assert_eq!(order(&dated), (vec!["early", "late", ENDING], true));
        let alone = [finding(ENDING, None), finding("undated", None)];
        assert_eq!(order(&alone), (vec!["undated", ENDING], true));
        let mixed = [finding("undated", None), finding("dated", Some(3))];
        assert_eq!(order(&mixed), (vec!["dated", "undated"], false));
    }
}
