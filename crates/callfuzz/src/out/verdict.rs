//! A run's `verdict.json`: what ran, what each check judged and failed, and
//! the failure modes it met.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::finding::{Finding, Section};
use super::order::by_call;
use super::words::{telling, Word};

/// What a lane states of its run; a field it does not state reads empty.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Run {
    /// The run's name, its directory's.
    pub run: String,
    pub lane: String,
    /// The run seed ([`super::seed_text`]).
    pub seed: String,
    /// Each network fault's rate in percent, by name (`drop`, `late` …), a
    /// name ending in `_ms` a bound in milliseconds, one ending in `_copies`
    /// a count of datagrams; empty on a clean run.
    pub faults: BTreeMap<String, u64>,
    /// The address the system under test takes the calls at, `sut` in a ladder.
    pub sut: Option<String>,
    /// Its other addresses, `sut` too.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub system_addresses: Vec<String>,
    pub asked: u64,
    pub placed: u64,
    pub wall_s: f64,
    /// Why the run did not complete, when it did not: its verdict is `ERROR`.
    pub error: Option<String>,
    /// What the lane says of the run beside its checks' counts, a line each.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

impl Run {
    /// Every address of the system the run states, for [`super::ladder`].
    pub fn system(&self) -> impl Iterator<Item = &str> {
        self.sut.iter().chain(&self.system_addresses).map(String::as_str)
    }
}

/// One check's counts: what it judged, in its own unit (calls, requests,
/// consults, or 1 for a check of the run), and its findings, which may
/// outnumber the units judged when one unit fails more than one way.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counts {
    pub judged: u64,
    pub failed: u64,
}

/// One failure mode of the run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signature {
    pub sig: String,
    pub check: String,
    pub clause: String,
    pub rule: Option<String>,
    /// The step as the signature reads it: none for a timeout
    /// ([`super::finding::signature_step`]).
    pub step: Option<String>,
    /// Its findings.
    pub findings: u64,
    /// The distinct calls among them.
    pub calls: u64,
    /// The calls that showed it first, by [`Finding::at_ms`], each counted
    /// under one signature alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first: Option<u64>,
    /// The words of the draw over-represented among those calls, where the
    /// lane states what its passing calls drew.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub words: Vec<Word>,
}

/// The `verdict.json` object.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Verdict {
    #[serde(flatten)]
    pub run: Run,
    /// The distinct calls some finding names.
    pub failed: u64,
    /// `PASS`, `FINDINGS` or `ERROR`.
    pub verdict: String,
    /// The checks that read the wire and the inputs the fuzzer controls.
    pub black_box: BTreeMap<String, Counts>,
    /// The checks that read inside the system under test; absent on a lane
    /// that runs none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sut_internal: Option<BTreeMap<String, Counts>>,
    /// The failure modes, most findings first.
    pub signatures: Vec<Signature>,
}

impl Verdict {
    /// The verdict of `run` over `findings` (their `sig` set), each check
    /// declared in its section with what it judged, each call's draw by the
    /// name its findings give it (`draws`).
    pub fn of(
        run: Run,
        checks: &BTreeMap<String, (Section, u64)>,
        findings: &[Finding],
        draws: &BTreeMap<String, String>,
    ) -> Self {
        let mut black_box = BTreeMap::new();
        let mut sut_internal: Option<BTreeMap<String, Counts>> = None;
        for (name, (section, judged)) in checks {
            let failed = findings.iter().filter(|f| &f.check == name).count() as u64;
            let counts = Counts { judged: *judged, failed };
            match section {
                Section::BlackBox => black_box.insert(name.clone(), counts),
                Section::SutInternal => {
                    sut_internal.get_or_insert_default().insert(name.clone(), counts)
                }
            };
        }
        let failed = findings.iter().filter_map(call_of).collect::<BTreeSet<_>>().len() as u64;
        let verdict = match (&run.error, findings.is_empty()) {
            (Some(_), _) => "ERROR",
            (None, false) => "FINDINGS",
            (None, true) => "PASS",
        };
        Verdict {
            run,
            failed,
            verdict: verdict.to_string(),
            black_box,
            sut_internal,
            signatures: signatures(findings, draws),
        }
    }

    /// The check's counts, whichever section holds it.
    pub fn counts(&self, check: &str) -> Option<Counts> {
        self.black_box
            .get(check)
            .or_else(|| self.sut_internal.as_ref().and_then(|s| s.get(check)))
            .copied()
    }
}

/// The call a finding names, by seed or else by Call-ID.
pub(super) fn call_of(f: &Finding) -> Option<&str> {
    f.seed.as_deref().or(f.call_id.as_deref())
}

/// The failure modes of `findings`, most findings first, then by signature.
fn signatures(findings: &[Finding], draws: &BTreeMap<String, String>) -> Vec<Signature> {
    let calls = by_call(findings);
    let mut first: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (call, ordered) in &calls {
        ordered.findings.iter().take(1).for_each(|f| first.entry(&f.sig).or_default().push(call));
    }
    let passing: Vec<&str> = draws
        .iter()
        .filter(|(call, _)| !calls.contains_key(call.as_str()))
        .map(|(_, draw)| draw.as_str())
        .collect();
    let words = |calls: &[&str]| {
        let drawn: Vec<&str> =
            calls.iter().filter_map(|call| draws.get(*call)).map(String::as_str).collect();
        telling(&drawn, &passing)
    };
    let mut by_sig: BTreeMap<&str, (Signature, BTreeSet<&str>)> = BTreeMap::new();
    for f in findings {
        let (row, calls) = by_sig.entry(f.sig.as_str()).or_insert_with(|| {
            let row = Signature {
                sig: f.sig.clone(),
                check: f.check.clone(),
                clause: f.clause.clone(),
                rule: f.rule.clone(),
                step: super::finding::signature_step(f),
                findings: 0,
                calls: 0,
                first: None,
                words: Vec::new(),
            };
            (row, BTreeSet::new())
        });
        row.findings += 1;
        calls.extend(call_of(f));
    }
    let mut rows: Vec<Signature> = by_sig
        .into_values()
        .map(|(row, calls)| {
            let first = first.get(row.sig.as_str()).map_or(&[][..], Vec::as_slice);
            let (count, words) = (first.len() as u64, words(first));
            Signature { calls: calls.len() as u64, first: Some(count), words, ..row }
        })
        .collect();
    rows.sort_by(|a, b| b.findings.cmp(&a.findings).then_with(|| a.sig.cmp(&b.sig)));
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(sig: &str, check: &str, seed: Option<&str>) -> Finding {
        Finding {
            sig: sig.into(),
            check: check.into(),
            clause: "c".into(),
            step: Some("alice:ring#2".into()),
            seed: seed.map(str::to_string),
            ..Finding::default()
        }
    }

    fn checks(rows: &[(&str, Section, u64)]) -> BTreeMap<String, (Section, u64)> {
        rows.iter().map(|(n, s, j)| (n.to_string(), (*s, *j))).collect()
    }

    /// Each check counts its findings in its own section; the signatures
    /// count findings and distinct calls, most findings first; the calls a
    /// finding names make `failed`.
    #[test]
    fn checks_land_in_their_section_and_signatures_count_calls() {
        let findings = [
            finding("b", "scenario", Some("0x1")),
            finding("a", "reaped", Some("0x1")),
            finding("b", "scenario", Some("0x2")),
            finding("b", "scenario", Some("0x2")),
            finding("c", "scenario", None),
        ];
        let checks = checks(&[
            ("scenario", Section::BlackBox, 10),
            ("echo", Section::BlackBox, 10),
            ("reaped", Section::SutInternal, 9),
        ]);
        let v = Verdict::of(Run::default(), &checks, &findings, &BTreeMap::new());
        assert_eq!(v.verdict, "FINDINGS");
        assert_eq!(v.failed, 2);
        assert_eq!(v.counts("scenario"), Some(Counts { judged: 10, failed: 4 }));
        assert_eq!(v.black_box["echo"], Counts { judged: 10, failed: 0 });
        assert_eq!(v.sut_internal.as_ref().unwrap()["reaped"], Counts { judged: 9, failed: 1 });
        let rows: Vec<(&str, u64, u64, Option<u64>)> =
            v.signatures.iter().map(|s| (s.sig.as_str(), s.findings, s.calls, s.first)).collect();
        assert_eq!(rows, [("b", 3, 2, Some(2)), ("a", 1, 1, Some(0)), ("c", 1, 0, Some(0))]);
        assert_eq!(v.signatures[0].step.as_deref(), Some("alice:ring"));
    }

    /// No finding passes; a stated error is `ERROR` whatever was found; a
    /// lane with no internal check writes no internal section.
    #[test]
    fn the_verdict_word_and_an_absent_internal_section() {
        let checks = checks(&[("scenario", Section::BlackBox, 3)]);
        let pass = Verdict::of(Run::default(), &checks, &[], &BTreeMap::new());
        assert_eq!(pass.verdict, "PASS");
        let json = serde_json::to_value(&pass).unwrap();
        assert!(json.get("sut_internal").is_none(), "{json}");
        let error = Run { error: Some("no records".into()), ..Run::default() };
        assert_eq!(Verdict::of(error, &checks, &[], &BTreeMap::new()).verdict, "ERROR");
    }
}
