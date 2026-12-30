//! What a failing call of a run needs to fail so, and the commands that place
//! what is left of it.

use std::collections::BTreeSet;
use std::path::Path;

use super::command::{typed, without, Again, Recorded};
use super::place::{free, place, Original};
use super::reduce::{reduce, Left, Reduced, Shown};
use super::replay::Options;
use super::{Refused, Say};
use crate::only::{as_drawn, not_reduced};
use crate::out::{by_call, seed_text, shell_word, Finding, RunFiles, Word, FINDINGS};

/// The calls one step places where the caller states none.
const TIMES: u32 = 3;

/// What the call of `seed` of the run under `dir` needs to fail as it first
/// did, or as the signature `options` names: the network faults of the run, the
/// pieces it drew and the words of its shape are taken away in halves while the
/// failure shows at least half as often as in the call as drawn. What is left is
/// then placed once more; the line `needs:` states it, and the commands that
/// place it follow, the generator's said to make the directory it names. A
/// failure the call does not show again, at the start or in what is left, is
/// said instead.
pub fn minimise(
    generator: &Path,
    dir: &Path,
    seed: u64,
    options: &Options,
    say: &mut Say<'_>,
) -> Result<(), Refused> {
    let run = Recorded::load(dir).map_err(Refused::Io)?;
    let original = Original::load(dir, seed)?;
    let files = RunFiles::load(dir).map_err(Refused::Io)?;
    let shown = shown_by(&files.findings, seed);
    if shown.is_empty() {
        let at = dir.join(FINDINGS);
        return Err(Refused::Nothing(format!("no finding of that seed in {}", at.display())));
    }
    let held = held_of(&shown, options.sig.as_deref())?;
    let told: &[Word] =
        files.verdict.signatures.iter().find(|s| s.sig == held.sig).map_or(&[], |s| &s.words);
    let times = options.times.unwrap_or(TIMES);
    let into = free(dir.join(format!("minimise-{}", seed_text(seed))));
    let faults = run.faults(&original.shape, &options.rates);
    let stated = |left: &Left| {
        let gone = faults.iter().filter(|fault| !left.faults.contains(fault));
        let rates = options.rates.iter().cloned().chain(gone.map(|fault| without(fault)));
        (rates.collect(), left.only(), left.shape.map(|shape| shape.filter()))
    };
    let mut usual: BTreeSet<String> = shown.iter().map(|f| f.sig.clone()).collect();
    let mut step = |n: usize, left: Option<&Left>| {
        let (rates, only, cells): (Vec<String>, _, _) = match left {
            Some(left) => stated(left),
            None => (options.rates.clone(), options.only.clone(), options.cells.clone()),
        };
        let (rates, only, cells) = (&rates, &only, cells.as_deref());
        let call = Again { seed, shape: &original.shape, times, rates, only, cells };
        let placed = place(generator, &run, &original, &call, &into.join(n.to_string()))?;
        if left.is_none() {
            usual.extend(placed.findings.iter().map(|f| f.sig.clone()));
        }
        let (failing, behind) = placed.showing(&held.sig, &usual);
        Ok(Shown { failing, behind, calls: placed.calls, draw: placed.draw })
    };
    say(format!("holding {}, {times} calls a step, each under {}", named(held), into.display()));
    let Some(Reduced { left, first, steps }) = reduce(&mut step, &faults, told, say)? else {
        say("not reduced: the call did not fail so again".into());
        return Ok(());
    };
    let last = step(steps + 1, Some(&left))?;
    say(format!("  {}. {} once more, what is left", steps + 1, last.told()));
    let needs = needs_of(&left, &last.draw, &original.shape);
    if !last.holds(&first) {
        say(format!(
            "not reduced: placed once more, what is left ({needs}) failed so in {}, the call as \
             drawn in {}: state a higher --times",
            last.told(),
            first.told()
        ));
        return Ok(());
    }
    say(format!("needs: {needs}"));
    let (rates, only, cells) = stated(&left);
    let next = free(dir.join(format!("shortest-{}", seed_text(seed))));
    let (rates, only, cells) = (&rates, &only, cells.as_deref());
    let call = Again { seed, shape: &original.shape, times, rates, only, cells };
    let args = run.again(&call, &next).map_err(Refused::Nothing)?;
    say("to place the shortest that still fails again:".into());
    say(format!("  {}", replayed(dir, &call)));
    say("or as a run of its own, in a directory that this command makes:".into());
    say(format!("  {}", typed(generator, &args, &next)));
    Ok(())
}

/// The cause the line `needs:` states: what is `left` of a call of `shape` as
/// `draw` spells it, then what the draw holds that no step takes away.
pub(super) fn needs_of(left: &Left, draw: &str, shape: &str) -> String {
    let needs = left.needs().into_iter().map(|piece| as_drawn(&piece, draw));
    let fixed = not_reduced(draw).into_iter().map(|note| format!("{note} (not reduced)"));
    let needs: Vec<String> = needs.chain(fixed).collect();
    match (needs.is_empty(), left.shape) {
        (false, _) => needs.join(", "),
        (true, Some(_)) => "nothing it drew: the plainest call fails so".into(),
        (true, None) => format!("nothing it drew: {shape} fails so undrawn"),
    }
}

/// The `callfuzz-out replay` of `call` of the run under `dir`.
fn replayed(dir: &Path, call: &Again<'_>) -> String {
    let reader = std::env::args().next().unwrap_or_else(|| "callfuzz-out".into());
    let (seed, times) = (seed_text(call.seed), call.times.to_string());
    let mut words = vec![reader, "replay".into(), dir.display().to_string(), seed];
    let mut state = |flag: &str, value: &str| words.extend([flag.to_string(), value.to_string()]);
    state("--times", &times);
    call.rates.iter().for_each(|rate| state("--fuzz-rate", rate));
    call.only.iter().for_each(|word| state("--fuzz-only", word));
    call.cells.iter().for_each(|cells| state("--fuzz-cells", cells));
    words.iter().map(|word| shell_word(word)).collect::<Vec<_>>().join(" ")
}

/// One finding of each signature the call of `seed` showed, the first first.
fn shown_by(findings: &[Finding], seed: u64) -> Vec<&Finding> {
    let mut seen = BTreeSet::new();
    let mut shown =
        by_call(findings).remove(seed_text(seed).as_str()).map(|c| c.findings).unwrap_or_default();
    shown.retain(|f| seen.insert(&f.sig));
    shown
}

/// The finding of `shown` whose signature is `sig`, the first where none is
/// stated. A signature the call did not show is refused with those it did.
pub(super) fn held_of<'a>(
    shown: &[&'a Finding],
    sig: Option<&str>,
) -> Result<&'a Finding, Refused> {
    let mut held = shown.iter().filter(|f| sig.is_none_or(|sig| f.sig == sig));
    held.next().copied().ok_or_else(|| {
        let rows: Vec<String> = shown.iter().map(|f| format!("\n  {}", named(f))).collect();
        let sig = sig.unwrap_or_default();
        Refused::Nothing(format!("the call did not show {sig:?}; it showed{}", rows.concat()))
    })
}

/// The signature of `f` and what it is made of.
fn named(f: &Finding) -> String {
    let words = [Some(&f.sig), Some(&f.check), Some(&f.clause), f.rule.as_ref(), f.step.as_ref()];
    words.into_iter().flatten().map(String::as_str).collect::<Vec<_>>().join(" ")
}
