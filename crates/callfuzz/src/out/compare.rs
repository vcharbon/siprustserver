//! Two runs of the same calls side by side: how many calls each failed one
//! way, then the calls one of them alone failed.

use std::collections::BTreeMap;
use std::path::Path;

use super::finding::seed_text;
use super::order::by_call;
use super::read::RunFiles;
use super::verdict::Signature;
use crate::draws::{read_draws, DRAWS};

/// A judged run and what it drew each of its calls as, by seed.
#[derive(Debug, Clone)]
pub struct Side {
    dir: String,
    files: RunFiles,
    draws: BTreeMap<String, String>,
}

impl Side {
    /// The run under `dir`, judged and with its [`DRAWS`]; an error names the
    /// file it could not read.
    pub fn load(dir: &Path) -> Result<Self, String> {
        let draws = read_draws(&dir.join(DRAWS))?;
        Ok(Side {
            dir: dir.display().to_string(),
            files: RunFiles::load(dir)?,
            draws: draws.into_values().map(|d| (seed_text(d.seed), d.desc)).collect(),
        })
    }
}

/// The lines comparing `a` to `b`: a tab-separated row per signature with the
/// calls each run failed that way, most calls first, then each run's own
/// failed calls, their signatures the first shown first. Refused, with the
/// reason, when the runs did not draw the same calls.
pub fn compare(a: &Side, b: &Side) -> Result<Vec<String>, String> {
    same_calls(a, b)?;
    let mut lines: Vec<String> = [("A", a), ("B", b)]
        .iter()
        .map(|(name, s)| {
            let run = &s.files.verdict;
            format!("{name}: {}: {} of {} calls failed", s.dir, run.failed, run.run.placed)
        })
        .collect();
    let mut rows: BTreeMap<&str, (&Signature, [u64; 2])> = BTreeMap::new();
    for (side, run) in [a, b].into_iter().enumerate() {
        for s in &run.files.verdict.signatures {
            rows.entry(&s.sig).or_insert((s, [0, 0])).1[side] = s.calls;
        }
    }
    let mut rows: Vec<_> = rows.into_values().collect();
    rows.sort_by_key(|(_, calls)| std::cmp::Reverse(calls[0] + calls[1]));
    lines.extend([String::new(), "sig\tA\tB\tcheck\tclause\trule\tstep".to_string()]);
    lines.extend(rows.into_iter().map(|(s, [in_a, in_b])| {
        let (rule, step) = (s.rule.as_deref().unwrap_or("-"), s.step.as_deref().unwrap_or("-"));
        format!("{}\t{in_a}\t{in_b}\t{}\t{}\t{rule}\t{step}", s.sig, s.check, s.clause)
    }));
    for (name, run, other) in [("A", a, b), ("B", b, a)] {
        let failed_there = by_call(&other.files.findings);
        let mut alone = by_call(&run.files.findings);
        alone.retain(|call, _| !failed_there.contains_key(call));
        lines.extend([String::new(), format!("failed in {name} alone: {}", alone.len())]);
        lines.extend(alone.iter().map(|(call, ordered)| {
            let mut sigs: Vec<&str> = ordered.findings.iter().map(|f| f.sig.as_str()).collect();
            sigs.dedup();
            let draw = run.draws.get(*call).map_or("", String::as_str);
            format!("{call}\t{}\t{draw}", sigs.join(" "))
        }));
    }
    Ok(lines)
}

/// Whether both runs drew the same calls, each seed as the same draw.
fn same_calls(a: &Side, b: &Side) -> Result<(), String> {
    for (one, other) in [(a, b), (b, a)] {
        let mut missing = one.draws.keys().filter(|seed| !other.draws.contains_key(*seed));
        if let Some(seed) = missing.next() {
            let n = 1 + missing.count();
            return Err(format!(
                "not the same calls: {n} of the {} of {} are not in {}, {seed} the first",
                one.draws.len(),
                one.dir,
                other.dir
            ));
        }
    }
    match a.draws.iter().find(|(seed, draw)| b.draws.get(*seed) != Some(draw)) {
        Some((seed, draw)) => Err(format!(
            "not the same calls: {seed} is drawn otherwise in each\n  {}: {draw}\n  {}: {}",
            a.dir,
            b.dir,
            b.draws.get(seed).map_or("", String::as_str)
        )),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap as Map;

    use super::super::{signature, Finding, Section, Verdict};
    use super::*;

    /// A run of `draws` (seed, draw), the calls of `failed` (seed, clause)
    /// failing.
    fn side(dir: &str, draws: &[(u64, &str)], failed: &[(u64, &str)]) -> Side {
        let finding = |&(seed, clause): &(u64, &str)| {
            let f = Finding {
                check: "outcome".into(),
                clause: clause.into(),
                seed: Some(seed_text(seed)),
                ..Finding::default()
            };
            Finding { sig: signature(&f), ..f }
        };
        let findings: Vec<Finding> = failed.iter().map(finding).collect();
        let checks = Map::from([("outcome".to_string(), (Section::BlackBox, 3))]);
        let verdict = Verdict::of(Default::default(), &checks, &findings, &Map::new());
        let draws = draws.iter().map(|(seed, draw)| (seed_text(*seed), draw.to_string()));
        let files = RunFiles { verdict, findings, messages: Vec::new() };
        Side { dir: dir.into(), files, draws: draws.collect() }
    }

    const CALLS: [(u64, &str); 3] = [(1, "one"), (2, "two"), (3, "three")];

    /// A row per signature with each run's calls, then the calls one run
    /// alone failed, with their draw.
    #[test]
    fn each_signature_counts_the_calls_of_both_runs() {
        let a = side("a", &CALLS, &[(1, "x"), (2, "x"), (2, "y")]);
        let b = side("b", &CALLS, &[(1, "x"), (3, "x")]);
        let text = compare(&a, &b).unwrap().join("\n");
        assert!(text.contains("\t2\t2\toutcome\tx\t-\t-\n"), "{text}");
        assert!(text.contains("\t1\t0\toutcome\ty\t-\t-\n"), "{text}");
        let alone =
            |name: &str, call: u64| format!("failed in {name} alone: 1\n{}", seed_text(call));
        assert!(text.contains(&alone("A", 2)) && text.contains("\ttwo\n"), "{text}");
        assert!(text.contains(&alone("B", 3)) && text.ends_with("\tthree"), "{text}");
    }

    /// Runs of other calls, or of one seed drawn otherwise, are refused.
    #[test]
    fn runs_of_other_calls_are_refused() {
        let a = side("a", &CALLS, &[]);
        let fewer = compare(&a, &side("b", &CALLS[..2], &[])).unwrap_err();
        assert!(fewer.contains("1 of the 3 of a are not in b"), "{fewer}");
        let otherwise = [(1, "one"), (2, "two"), (3, "four")];
        let other = compare(&a, &side("b", &otherwise, &[])).unwrap_err();
        assert!(other.contains("drawn otherwise") && other.contains("b: four"), "{other}");
    }
}
