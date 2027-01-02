//! `TRIAGE.md`, the page a reader opens first, generated from the three data
//! files: the run's line, each check's counts, a row per failure mode, then
//! per failure mode that leads a call what follows it, the words of the draw
//! that tell its calls, and one of its findings with the ladder of its call.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use super::finding::Finding;
use super::ladder::ladder;
use super::order::{by_call, Ordered};
use super::read::RunFiles;
use super::verdict::{call_of, Counts, Signature};
use super::words::{FAILING_AT_LEAST, PASSING_AT_LEAST};

/// The page of `files`.
pub fn render(files: &RunFiles) -> String {
    let v = &files.verdict;
    let mut out = format!("# callfuzz {}: {}\n\n", v.run.run, v.verdict);
    let faults: Vec<String> = v.run.faults.iter().map(|(k, v)| fault(k, *v)).collect();
    let faults = if faults.is_empty() { "clean".to_string() } else { faults.join(" ") };
    let seed = if v.run.seed.is_empty() { "none" } else { &v.run.seed };
    let _ = writeln!(
        out,
        "lane `{}` · seed `{seed}` · faults {faults} · asked {} · placed {} · failed {} call(s) · wall {:.1} s",
        v.run.lane, v.run.asked, v.run.placed, v.failed, v.run.wall_s
    );
    for note in &v.run.notes {
        let _ = writeln!(out, "\n{}", cell(note));
    }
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
    let calls = by_call(&files.findings);
    let untold = calls.values().filter(|call| !call.known).count();
    out.push_str(
        "\n## Signatures\n\nEach failed call counts in `first` once, under the first finding it \
         shows; its later ones may follow from it.",
    );
    if untold > 0 {
        let _ = write!(out, " In {untold} call(s) no instant tells which finding came first.");
    }
    out.push_str(
        "\n\n| sig | check | clause | rule | step | first | calls | findings |\n\
         |---|---|---|---|---|---:|---:|---:|\n",
    );
    let leads = |s: &Signature| s.first.unwrap_or(s.calls);
    let mut signatures: Vec<&Signature> = v.signatures.iter().collect();
    signatures.sort_by_key(|s| std::cmp::Reverse(leads(s)));
    for s in &signatures {
        let _ = writeln!(
            out,
            "| `{}` | {} | {} | {} | {} | {} | {} | {} |",
            s.sig,
            cell(&s.check),
            cell(&s.clause),
            cell(s.rule.as_deref().unwrap_or("")),
            cell(s.step.as_deref().unwrap_or("")),
            leads(s),
            s.calls,
            s.findings
        );
    }
    for s in signatures.into_iter().filter(|s| leads(s) > 0 || s.calls == 0) {
        signature_section(&mut out, files, s, &calls);
    }
    out
}

/// The section of a failure mode that leads a call of `calls`, or that names
/// no call: its representative finding, the first whose call's messages the
/// run kept (else its first), and that call's ladder.
fn signature_section(
    out: &mut String,
    files: &RunFiles,
    s: &Signature,
    calls: &BTreeMap<&str, Ordered<'_>>,
) {
    let led: Vec<&Ordered> =
        calls.values().filter(|c| c.findings.first().is_some_and(|f| f.sig == s.sig)).collect();
    let of_sig: Vec<&Finding> = match led.is_empty() {
        true => files.findings.iter().filter(|f| f.sig == s.sig).collect(),
        false => led.iter().filter_map(|c| c.findings.first().copied()).collect(),
    };
    let messages_of = |f: &Finding| call_of(f).map(|c| files.messages_of(c)).unwrap_or_default();
    let kept = |f: &Finding| !messages_of(f).is_empty();
    let Some(f) = of_sig.iter().copied().find(|f| kept(f)).or(of_sig.first().copied()) else {
        return;
    };
    let _ = writeln!(out, "\n## `{}` {} / {}\n", s.sig, s.check, cell(&s.clause));
    consequences(out, s, &led);
    words(out, s);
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
    let messages = messages_of(f);
    if let Some((at, start)) = f.at_ms.zip(messages.iter().map(|m| m.t_ms).min()) {
        let _ = writeln!(out, "- shown at +{}ms", at.saturating_sub(start));
    }
    if messages.is_empty() {
        out.push_str("\n(no message of this finding's call was kept)\n");
        return;
    }
    let _ = writeln!(
        out,
        "\n```text\n{}\n```",
        ladder(&messages, files.verdict.run.system()).join("\n")
    );
}

/// What the calls of `led`, led by `s`, show after it, most calls first.
fn consequences(out: &mut String, s: &Signature, led: &[&Ordered<'_>]) {
    let mut after: BTreeMap<&str, (&Finding, usize)> = BTreeMap::new();
    for call in led {
        let later: BTreeMap<&str, &Finding> =
            call.findings.iter().filter(|f| f.sig != s.sig).map(|f| (f.sig.as_str(), *f)).collect();
        later.into_iter().for_each(|(sig, f)| after.entry(sig).or_insert((f, 0)).1 += 1);
    }
    let mut after: Vec<(&str, (&Finding, usize))> = after.into_iter().collect();
    after.sort_by_key(|(_, (_, calls))| std::cmp::Reverse(*calls));
    for (sig, (f, calls)) in after {
        let rule = f.rule.as_deref().map(|r| format!(" {}", cell(r))).unwrap_or_default();
        let _ = writeln!(out, "- then, in {calls} call(s): `{sig}` {}{rule}", cell(&f.clause));
    }
    let untold = led.iter().filter(|c| !c.known).count();
    if untold > 0 {
        let _ = writeln!(out, "- in {untold} of its {} call(s) that order is not known", led.len());
    }
}

/// The words of the draw that tell the calls of `s`, or why none is told.
fn words(out: &mut String, s: &Signature) {
    for w in &s.words {
        let _ = writeln!(
            out,
            "- drawn `{}`: in {} of {} failing, {} of {} passing",
            w.word, w.failing, w.of_failing, w.passing, w.of_passing
        );
    }
    if s.words.is_empty() && s.first.is_some_and(|first| first > 0) {
        let _ = writeln!(
            out,
            "- no word of the draw tells its calls (told from {FAILING_AT_LEAST} failing and \
             {PASSING_AT_LEAST} passing calls)"
        );
    }
}

/// `text` on one line, safe in a table cell.
fn cell(text: &str) -> String {
    text.replace('|', "\\|").replace(['\n', '\r'], " ")
}

/// One network fault as the page states it, in the unit its name says
/// ([`super::Run::faults`]).
fn fault(name: &str, value: u64) -> String {
    let unit = match name {
        n if n.ends_with("_ms") => "ms",
        n if n.ends_with("_copies") => "",
        _ => "%",
    };
    format!("{name}={value}{unit}")
}

#[cfg(test)]
mod tests {
    use super::fault;

    #[test]
    fn a_fault_reads_as_a_rate_a_bound_or_a_count() {
        assert_eq!(fault("lost_copies", 3), "lost_copies=3");
        assert_eq!(fault("drop", 2), "drop=2%");
        assert_eq!(fault("late_max_ms", 2000), "late_max_ms=2000ms");
    }
}
