//! What a failing call of a run needs to fail so, and the commands that place
//! what is left of it.

use std::collections::BTreeSet;
use std::path::Path;

use super::command::{typed, without, Again, Recorded};
use super::control::{controls, fail_so, Held, Tried};
use super::place::{free, place, Generator, Original, Placed};
use super::reduce::{reduce, Left, Reduced, Shown};
use super::replay::Options;
use super::wire::Wire;
use super::{Refused, Say};
use crate::only::{as_drawn, not_reduced};
use crate::out::{by_call, seed_text, shell_word, Finding, RunFiles, Word, FINDINGS};
use crate::Stretch;

/// The calls one step places where the caller states none.
const TIMES: u32 = 3;

/// The requests a word of a draw names by its first letters (`cancel`,
/// `info(alice)`, `prack-hold`).
const REQUESTS: [&str; 5] = ["ACK", "CANCEL", "INFO", "PRACK", "REFER"];
/// The words of a shape that tell what its parties send, and the requests a
/// value of them names (`end=cancel-after-final`, `then=glare-info`), a
/// re-INVITE not among them. A value that withholds one names none.
const ACTS: [&str; 3] = ["early", "then", "end"];
const ACT_REQUESTS: [&str; 6] = ["BYE", "CANCEL", "INFO", "OPTIONS", "PRACK", "UPDATE"];

/// What the call of `seed` of the run under `dir` needs to fail as it first
/// did, or as the signature `options` names: the network faults of the run, the
/// pieces it drew and the words of its shape are taken away in halves while the
/// failure shows at least half as often as in the call as drawn. What is left is
/// then placed once more, and where any word is, a plain call as long and one of
/// as many messages in its place ([`controls`]): one that fails so, by that
/// length or that count, takes the place of the words. The line `needs:` states the cause, and the commands that
/// place it follow, the generator's said to make the directory it names. A
/// failure the call does not show again, at the start or in what is left, is
/// said instead.
pub fn minimise(
    generator: &dyn Generator,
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
    let usual = shown.iter().map(|f| f.sig.clone()).collect();
    let sig = &held.sig;
    let placing = Placing { generator, run, original, seed, times, options, faults, sig };
    let mut steps = Steps { placing: &placing, into: &into, usual };
    say(format!("holding {}, {times} calls a step, each under {}", named(held), into.display()));
    let mut step = |n: usize, left: Option<&Left>| Ok(steps.place(n, left, None)?.0);
    let Some(Reduced { left, first, steps: n }) = reduce(&mut step, &placing.faults, told, say)?
    else {
        say("not reduced: the call did not fail so again".into());
        return Ok(());
    };
    let (last, placed) = steps.place(n + 1, Some(&left), None)?;
    say(format!("  {}. {} once more, what is left", n + 1, last.told()));
    let wire = Wire::most(&Wire::failing(&placed, sig)?);
    let words = words_of(&left, &last.draw, wire.as_ref().map(|wire| &wire.sent));
    let needs = needs_of(&words, &left, &placing.original.shape);
    if !last.holds(&first) {
        say(format!(
            "not reduced: placed once more, what is left ({needs}) failed so in {}, the call as \
             drawn in {}: state a higher --times",
            last.told(),
            first.told()
        ));
        return Ok(());
    }
    let tried = match (left.shape, &wire) {
        (Some(_), Some(wire)) if !words.is_empty() => {
            let held = Held { sig, first: &first, left: wire };
            controls(&held, &mut |k, by| steps.place(n + 1 + k, Some(&Left::nothing()), Some(by)))?
        }
        _ => Tried::default(),
    };
    tried.lines(n + 1).into_iter().for_each(&mut *say);
    let same = tried.same(&first);
    match &same[..] {
        [] => say(format!("needs: {needs}")),
        same => say(format!("needs: nothing it drew: {}", fail_so(same))),
    }
    if !words.is_empty() && same.is_empty() {
        say(tried.none_of_it());
    }
    let next = |tail: &str| free(dir.join(format!("shortest-{}{tail}", seed_text(seed))));
    if same.is_empty() {
        let what = "the shortest that still fails";
        return placing.commands(dir, &next(""), what, &left, None, say);
    }
    for (control, tail) in same.iter().zip(["", "-messages"]) {
        let by = Some(control.by);
        placing.commands(dir, &next(tail), &control.what, &Left::nothing(), by, say)?;
    }
    Ok(())
}

/// A call of a run to place again, and by what.
struct Placing<'a> {
    generator: &'a dyn Generator,
    run: Recorded,
    original: Original,
    seed: u64,
    times: u32,
    options: &'a Options,
    /// The network faults of the run.
    faults: Vec<String>,
    /// The signature held.
    sig: &'a str,
}

impl Placing<'_> {
    /// `then` of the call as what is `left` of it, or as drawn, drawn out `by`
    /// what is said, else as the caller states.
    fn call<T>(
        &self,
        left: Option<&Left>,
        by: Option<Stretch>,
        then: impl FnOnce(&Again<'_>) -> T,
    ) -> T {
        let Options { rates, only, cells, stretch, .. } = self.options;
        let (rates, only, cells) = match left {
            Some(left) => {
                let gone = self.faults.iter().filter(|fault| !left.faults.contains(fault));
                let rates = rates.iter().cloned().chain(gone.map(|fault| without(fault)));
                (rates.collect(), left.only(), left.shape.map(|shape| shape.filter()))
            }
            None => (rates.clone(), only.clone(), cells.clone()),
        };
        then(&Again {
            seed: self.seed,
            shape: &self.original.shape,
            times: self.times,
            rates: &rates,
            only: &only,
            cells: cells.as_deref(),
            stretch: by.or(*stretch),
        })
    }

    /// Tell the two commands that place `what` again, the call as what is
    /// `left` of it drawn out `by`: the reader's on the run under `dir`, and the
    /// generator's, which writes under `next`.
    fn commands(
        &self,
        dir: &Path,
        next: &Path,
        what: &str,
        left: &Left,
        by: Option<Stretch>,
        say: &mut Say<'_>,
    ) -> Result<(), Refused> {
        let again = |call: &Again<'_>| (replayed(dir, call), self.run.again(call, next));
        let (replay, args) = self.call(Some(left), by, again);
        let args = args.map_err(Refused::Nothing)?;
        say(format!("to place {what} again:"));
        say(format!("  {replay}"));
        say("or as a run of its own, in a directory that this command makes:".into());
        say(format!("  {}", typed(self.generator.program(), &args, next)));
        Ok(())
    }
}

/// The steps of one reduction, each judged for the signature held.
struct Steps<'a> {
    placing: &'a Placing<'a>,
    /// The directory of their own directories.
    into: &'a Path,
    /// The signatures the call showed as drawn.
    usual: BTreeSet<String>,
}

impl Steps<'_> {
    /// The `n`th step ([`Placing::call`]).
    fn place(
        &mut self,
        n: usize,
        left: Option<&Left>,
        by: Option<Stretch>,
    ) -> Result<(Shown, Placed), Refused> {
        let Placing { generator, run, original, sig, .. } = self.placing;
        let into = self.into.join(n.to_string());
        let placed =
            self.placing.call(left, by, |call| place(*generator, run, original, call, &into))?;
        if left.is_none() {
            self.usual.extend(placed.findings.iter().map(|f| f.sig.clone()));
        }
        let (failing, behind) = placed.showing(sig, &self.usual);
        let draw = placed.draw.clone();
        Ok((Shown { failing, behind, calls: placed.calls, draw }, placed))
    }
}

/// The words of the cause: what is `left` of a call as `draw` spells it, one
/// that names a request its parties, who sent `sent`, did not send said to be
/// so, where that is known; then what the draw holds that no step takes away.
pub(super) fn words_of(left: &Left, draw: &str, sent: Option<&BTreeSet<String>>) -> Vec<String> {
    let word = |piece: String| {
        let request = sent.zip(request_of(&piece)).filter(|(sent, name)| !sent.contains(*name));
        let unsent = request.map(|(_, name)| format!(" (no {name} was sent)"));
        as_drawn(&piece, draw) + &unsent.unwrap_or_default()
    };
    let fixed = not_reduced(draw).into_iter().map(|note| format!("{note} (not reduced)"));
    left.needs().into_iter().map(word).chain(fixed).collect()
}

/// The request a party sends by `word`, a piece of a draw or a word of a shape.
fn request_of(word: &str) -> Option<&'static str> {
    let named = |name: &str, among: &[&'static str]| {
        among.iter().find(|method| method.eq_ignore_ascii_case(name)).copied()
    };
    let mut names = word.split(|c: char| !c.is_ascii_alphabetic());
    match word.split_once('=') {
        Some((act, value)) if ACTS.contains(&act) && !value.ends_with("-withheld") => {
            names.find_map(|name| named(name, &ACT_REQUESTS))
        }
        _ => names.next().and_then(|name| named(name, &REQUESTS)),
    }
}

/// The cause the line `needs:` states: the `words` of what is `left` of a call
/// of `shape`, or that it needs none.
pub(super) fn needs_of(words: &[String], left: &Left, shape: &str) -> String {
    match (words.is_empty(), left.shape) {
        (false, _) => words.join(", "),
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
    call.stretch.iter().for_each(|by| state("--fuzz-stretch", &by.to_string()));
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
