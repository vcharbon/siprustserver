//! What a failing call drew, taken away one dimension at a time while the
//! failure still shows.

use std::path::Path;

use super::command::{typed, Again, Recorded};
use super::place::{free, place, Original};
use super::replay::Options;
use super::{Refused, Say};
use crate::dims::drawn_in;
use crate::out::{by_call, seed_text, shell_word, Finding, RunFiles, FINDINGS};

/// The calls one step places where the caller states none.
const TIMES: u32 = 3;

/// What the call of `seed` of the run under `dir` needs to
/// fail as it first did: each dimension it drew, in the table's order, put at
/// rate 0 and left there where the failure still shows in one call at least of
/// a step, then the commands that still fail, the generator's naming a
/// directory not written yet. Its cell stays. A failure the call does not show
/// again is said, and nothing is reduced.
pub fn minimise(
    generator: &Path,
    dir: &Path,
    seed: u64,
    options: &Options,
    say: &mut Say<'_>,
) -> Result<(), Refused> {
    let run = Recorded::load(dir).map_err(Refused::Io)?;
    let original = Original::load(dir, seed)?;
    let findings = RunFiles::load(dir).map_err(Refused::Io)?.findings;
    let held = first_of(&findings, seed).ok_or_else(|| {
        let at = dir.join(FINDINGS);
        Refused::Nothing(format!("no finding of that seed in {}", at.display()))
    })?;
    let times = options.times.unwrap_or(TIMES);
    let into = free(dir.join(format!("minimise-{}", seed_text(seed))));
    let stated = |rates: &[String]| [&options.rates[..], rates].concat();
    let mut step = |name: &str, rates: &[String]| {
        let call = Again { seed, shape: &original.shape, times, rates: &stated(rates) };
        let placed = place(generator, &run, &original, &call, &into.join(name))?;
        let drew = drawn_in(&placed.draw).iter().map(|dim| dim.row().word).collect();
        Ok(Shown { failing: placed.failed(|f| f.sig == held.sig), calls: placed.calls, drew })
    };
    let words = [Some(&held.check), Some(&held.clause), held.rule.as_ref(), held.step.as_ref()];
    let held_as = words.into_iter().flatten().cloned().collect::<Vec<_>>().join(" ");
    say(format!("holding {} {held_as}, {times} calls a step", held.sig));
    let Some(rates) = reduce(&mut step, say)? else {
        say(format!("not reduced: the call did not fail so again; read {}", into.display()));
        return Ok(());
    };
    let rates = stated(&rates);
    let reader = std::env::args().next().unwrap_or_else(|| "callfuzz-out".into());
    let flags: String = rates.iter().map(|rate| format!(" --fuzz-rate {rate}")).collect();
    let (reader, at) = (shell_word(&reader), shell_word(&dir.display().to_string()));
    let next = free(dir.join(format!("shortest-{}", seed_text(seed))));
    let call = Again { seed, shape: &original.shape, times, rates: &rates };
    let args = run.again(&call, &next).map_err(Refused::Nothing)?;
    say("the shortest that still fails:".into());
    say(format!("  {reader} replay {at} {} --times {times}{flags}", seed_text(seed)));
    say(format!("  {}", typed(generator, &args, &next)));
    Ok(())
}

/// The finding the call of `seed` showed first.
fn first_of(findings: &[Finding], seed: u64) -> Option<&Finding> {
    by_call(findings).get(seed_text(seed).as_str())?.findings.first().copied()
}

/// What one step showed: the calls that failed so, of those placed, and the
/// words of the dimensions each drew.
pub(super) struct Shown {
    pub failing: usize,
    pub calls: u64,
    pub drew: Vec<&'static str>,
}

impl Shown {
    /// `k of n`.
    fn told(&self) -> String {
        format!("{} of {}", self.failing, self.calls)
    }
}

/// Places the call with these rates, under a name no other step has.
type Step<'a> = dyn FnMut(&str, &[String]) -> Result<Shown, Refused> + 'a;

/// The rates that take away the dimensions of the call the failure does
/// without, those a drop lets in among them, what each step showed told as it
/// is known; none where the failure does not show at the start.
pub(super) fn reduce(
    step: &mut Step<'_>,
    say: &mut Say<'_>,
) -> Result<Option<Vec<String>>, Refused> {
    let first = step("all", &[])?;
    say(format!("  as drawn, {}: {}", first.told(), first.drew.join(" ")));
    if first.failing == 0 {
        return Ok(None);
    }
    if (first.failing as u64) < first.calls {
        say("  it fails so only sometimes: a dimension may be kept by chance, state a higher \
             --times"
            .into());
    }
    let mut rates: Vec<String> = Vec::new();
    for word in &first.drew {
        let before = rates.len();
        let shown = without(word, &first.drew, &mut rates, step)?;
        let told = shown.told();
        if shown.failing == 0 {
            rates.truncate(before);
            say(format!("  {word} kept: {told} without it"));
            continue;
        }
        let let_in = match rates[before + 1..].join(" ") {
            none if none.is_empty() => none,
            rates => format!(", and with what that lets in at 0 ({rates})"),
        };
        say(format!("  {word} dropped: {told} without it{let_in}"));
    }
    Ok(Some(rates))
}

/// The step with `word` at rate 0, added to `rates` with each dimension that
/// comes in for it: one the call draws that is none of `drawn`.
fn without(
    word: &str,
    drawn: &[&str],
    rates: &mut Vec<String>,
    step: &mut Step<'_>,
) -> Result<Shown, Refused> {
    let mut name = format!("no-{word}");
    rates.push(format!("{word}=0"));
    loop {
        let shown = step(&name, rates)?;
        let zeroed = |word: &str| rates.contains(&format!("{word}=0"));
        let came: Vec<_> =
            shown.drew.iter().filter(|w| !drawn.contains(w) && !zeroed(w)).copied().collect();
        if came.is_empty() {
            return Ok(shown);
        }
        name = format!("{name}-{}", came.join("-"));
        rates.extend(came.iter().map(|word| format!("{word}=0")));
    }
}
