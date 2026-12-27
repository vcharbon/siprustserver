//! What a failing call drew, taken away one dimension at a time while the
//! failure still shows.

use std::path::Path;

use super::command::{Again, Recorded};
use super::place::{free, place, Original};
use super::replay::Options;
use super::Refused;
use crate::dims::drawn_in;
use crate::out::{by_call, seed_text, shell_word, Finding, RunFiles, FINDINGS};

/// The calls one step places where the caller states none.
const TIMES: u32 = 3;

/// The lines telling what the call of `seed` of the run under `dir` needs to
/// fail as it first did: each dimension it drew, in the table's order, put at
/// rate 0 and left there where the failure still shows in one call at least of
/// a step, then the commands that still fail. Its cell stays. A failure the
/// call does not show again is said, and nothing is reduced.
pub fn minimise(
    generator: &Path,
    dir: &Path,
    seed: u64,
    options: &Options,
) -> Result<Vec<String>, Refused> {
    let run = Recorded::load(dir).map_err(Refused::Io)?;
    let original = Original::load(dir, seed)?;
    let findings = RunFiles::load(dir).map_err(Refused::Io)?.findings;
    let held = first_of(&findings, seed).ok_or_else(|| {
        let at = dir.join(FINDINGS);
        Refused::Nothing(format!("no finding of that seed in {}", at.display()))
    })?;
    let times = options.times.unwrap_or(TIMES);
    let into = free(dir.join(format!("minimise-{}", seed_text(seed))));
    let mut last = None;
    let mut fails = |name: &str, rates: &[String]| {
        let rates: Vec<String> = options.rates.iter().chain(rates).cloned().collect();
        let call = Again { seed, shape: &original.shape, times, rates: &rates };
        let placed = place(generator, &run, &original, &call, &into.join(name))?;
        let shown = placed.failed(|f| f.sig == held.sig);
        let told = format!("{shown} of {}", placed.calls);
        if shown > 0 {
            last = Some(placed.command);
        }
        Ok((shown > 0, told))
    };
    let words = [Some(&held.check), Some(&held.clause), held.rule.as_ref(), held.step.as_ref()];
    let held_as = words.into_iter().flatten().cloned().collect::<Vec<_>>().join(" ");
    let mut lines = vec![format!("holding {} {held_as}", held.sig)];
    let drawn: Vec<&str> = drawn_in(&original.draw).iter().map(|dim| dim.row().word).collect();
    let (steps, rates) = reduce(&drawn, &mut fails)?;
    lines.extend(steps);
    let Some(rates) = rates else {
        lines.push(format!("not reduced: the call did not fail so again; read {}", into.display()));
        return Ok(lines);
    };
    let reader = std::env::args().next().unwrap_or_else(|| "callfuzz-out".into());
    let stated = options.rates.iter().chain(&rates);
    let stated: String = stated.map(|rate| format!(" --fuzz-rate {rate}")).collect();
    let at = shell_word(&dir.display().to_string());
    lines.push("the shortest that still fails:".into());
    lines.push(format!("  {} replay {at} {}{stated}", shell_word(&reader), seed_text(seed)));
    lines.extend(last.map(|command| format!("  {command}")));
    Ok(lines)
}

/// The finding the call of `seed` showed first.
fn first_of(findings: &[Finding], seed: u64) -> Option<&Finding> {
    by_call(findings).get(seed_text(seed).as_str())?.findings.first().copied()
}

/// One step: whether the failure shows with these rates, and in how many
/// calls, under the step's name.
type Fails<'a> = dyn FnMut(&str, &[String]) -> Result<(bool, String), Refused> + 'a;

/// What each dimension of `drawn` does to the failure, a line each, and the
/// rates that take away those it does without; no rates where it does not show
/// at the start.
pub(super) fn reduce(
    drawn: &[&str],
    fails: &mut Fails<'_>,
) -> Result<(Vec<String>, Option<Vec<String>>), Refused> {
    let (shows, told) = fails("all", &[])?;
    let mut lines = vec![format!("  {told}\tas drawn: {}", drawn.join(" "))];
    if !shows {
        return Ok((lines, None));
    }
    let mut rates: Vec<String> = Vec::new();
    for word in drawn {
        rates.push(format!("{word}=0"));
        let (shows, told) = fails(&format!("no-{word}"), &rates)?;
        let kept = match shows {
            true => "dropped: it still fails",
            false => {
                rates.pop();
                "kept: the failure goes with it"
            }
        };
        lines.push(format!("  {told}\twithout {word}\t{kept}"));
    }
    Ok((lines, Some(rates)))
}
