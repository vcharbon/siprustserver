//! `TRIAGE.md`, the page a reader opens first, generated from the three data
//! files: the run's line, each check's counts, a row per failure mode, then
//! per failure mode its first finding and the ladder of its call.

use std::fmt::Write as _;

use super::finding::{parse_seed, Finding};
use super::ladder::ladder;
use super::read::RunFiles;
use super::verdict::{Counts, Signature};

/// The page of `files`.
pub fn render(files: &RunFiles) -> String {
    let v = &files.verdict;
    let mut out = format!("# callfuzz {}: {}\n\n", v.run.run, v.verdict);
    let faults: Vec<String> = v.run.faults.iter().map(|(k, v)| fault(k, *v)).collect();
    let faults = if faults.is_empty() { "clean".to_string() } else { faults.join(" ") };
    let _ = writeln!(
        out,
        "lane `{}` · seed `{}` · faults {faults} · asked {} · placed {} · failed {} call(s) · wall {:.1} s",
        v.run.lane, v.run.seed, v.run.asked, v.run.placed, v.failed, v.run.wall_s
    );
    if let Some(error) = &v.run.error {
        let _ = writeln!(out, "\n**ERROR**: {}", cell(error));
    }
    out.push_str("\n## Checks\n\n| section | check | judged | failed |\n|---|---|---:|---:|\n");
    let sections = [("black box", Some(&v.black_box)), ("SUT internal", v.sut_internal.as_ref())];
    for (section, checks) in sections {
        for (name, Counts { judged, failed }) in checks.into_iter().flatten() {
            let _ = writeln!(out, "| {section} | {name} | {judged} | {failed} |");
        }
    }
    if v.signatures.is_empty() {
        return out;
    }
    out.push_str(
        "\n## Signatures\n\n| sig | check | clause | rule | step | findings | calls |\n\
         |---|---|---|---|---|---:|---:|\n",
    );
    for s in &v.signatures {
        let _ = writeln!(
            out,
            "| `{}` | {} | {} | {} | {} | {} | {} |",
            s.sig,
            cell(&s.check),
            cell(&s.clause),
            cell(s.rule.as_deref().unwrap_or("")),
            cell(s.step.as_deref().unwrap_or("")),
            s.findings,
            s.calls
        );
    }
    for s in &v.signatures {
        signature_section(&mut out, files, s);
    }
    out
}

/// A failure mode's section: its representative finding, the first whose
/// call's messages the run kept (else its first), and that call's ladder.
fn signature_section(out: &mut String, files: &RunFiles, s: &Signature) {
    let of_sig: Vec<&Finding> = files.findings.iter().filter(|f| f.sig == s.sig).collect();
    let seed_of = |f: &Finding| f.seed.as_deref().and_then(parse_seed);
    let kept = |f: &Finding| seed_of(f).is_some_and(|seed| !files.messages_of(seed).is_empty());
    let Some(f) = of_sig.iter().copied().find(|f| kept(f)).or(of_sig.first().copied()) else {
        return;
    };
    let _ = writeln!(out, "\n## `{}` {} / {}\n", s.sig, s.check, cell(&s.clause));
    let facts = [
        ("rule", &f.rule),
        ("step", &f.step),
        ("phase", &f.phase),
        ("shape", &f.shape),
        ("seed", &f.seed),
        ("call", &f.call_id),
    ];
    let facts: Vec<String> =
        facts.iter().filter_map(|(k, v)| v.as_deref().map(|v| format!("{k} `{v}`"))).collect();
    if !facts.is_empty() {
        let _ = writeln!(out, "- {}", facts.join(" · "));
    }
    for (k, v) in [("expected", &f.expected), ("observed", &f.observed), ("draw", &f.draw)] {
        if let Some(v) = v {
            let _ = writeln!(out, "- {k}: {}", cell(v));
        }
    }
    for (k, v) in [("replay", &f.replay), ("ladder", &f.ladder)] {
        if let Some(v) = v {
            let _ = writeln!(out, "- {k}: `{v}`");
        }
    }
    let messages = seed_of(f).map(|seed| files.messages_of(seed)).unwrap_or_default();
    if messages.is_empty() {
        out.push_str("\n(no message of this finding's call was kept)\n");
        return;
    }
    let _ = writeln!(
        out,
        "\n```text\n{}\n```",
        ladder(&messages, files.verdict.run.sut.as_deref()).join("\n")
    );
}

/// `text` on one line, safe in a table cell.
fn cell(text: &str) -> String {
    text.replace('|', "\\|").replace(['\n', '\r'], " ")
}

/// One network fault as the page states it: a name ending in `_ms` is a bound
/// in milliseconds, any other a rate in percent.
fn fault(name: &str, value: u64) -> String {
    let unit = if name.ends_with("_ms") { "ms" } else { "%" };
    format!("{name}={value}{unit}")
}

#[cfg(test)]
mod tests {
    use super::fault;

    #[test]
    fn a_fault_reads_as_a_rate_or_a_bound() {
        assert_eq!(fault("drop", 2), "drop=2%");
        assert_eq!(fault("late_max_ms", 2000), "late_max_ms=2000ms");
    }
}
