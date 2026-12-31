//! One call of a run, placed `times` over: how many of them failed, and how.

use std::path::Path;

use super::command::{takes_a_fault_away, Again, Recorded};
use super::place::{claimed, place, Generator, Original, Placed};
use super::{Refused, Say};
use crate::out::seed_text;
use crate::Stretch;

/// What a replay is asked beside its call.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Options {
    pub times: Option<u32>,
    /// Rates stated after the run's own, `<word>=<percent>`; `drop-rate=0`,
    /// `dup-rate=0`, `late-rate=0` and `echo-rate=0` take that network fault
    /// of the run away.
    pub rates: Vec<String>,
    /// The pieces of the draw kept ([`crate::Only::parse`]), in place of the
    /// run's own; empty where none is stated.
    pub only: Vec<String>,
    /// The cells drawn among, in place of the run's own filter.
    pub cells: Option<String>,
    /// What the call is drawn out by, in place of the run's own.
    pub stretch: Option<Stretch>,
    /// The signature of the failure to hold, a reduction's.
    pub sig: Option<String>,
}

impl Options {
    /// Reads `--times <n>`, `--fuzz-cells <filter>`, `--fuzz-stretch <words>`,
    /// `--sig <signature>` and, repeatable, `--fuzz-rate <word>=<percent>` and `--fuzz-only <word>`.
    pub fn parse(args: &[&str]) -> Result<Self, String> {
        let mut options = Options::default();
        for pair in args.chunks(2) {
            match pair {
                ["--times", n] => match n.parse() {
                    Ok(n) if n > 0 => options.times = Some(n),
                    _ => return Err(format!("--times {n:?} is no number of calls")),
                },
                ["--fuzz-rate", rate] => {
                    if !takes_a_fault_away(rate) {
                        crate::FuzzConfig::default().rates.state(rate)?;
                    }
                    options.rates.push(rate.to_string());
                }
                ["--fuzz-only", word] => options.only.push(word.to_string()),
                ["--fuzz-cells", cells] => options.cells = Some(cells.to_string()),
                ["--fuzz-stretch", by] => options.stretch = Some(by.parse()?),
                ["--sig", sig] => options.sig = Some(sig.to_string()),
                _ => return Err(format!("unknown arguments {pair:?}")),
            }
        }
        crate::Only::parse(&options.only)?;
        Ok(options)
    }
}

/// How the call of `seed` of the run under `dir` fares when `generator` places
/// it again, once unless `options` says more, in one run under
/// `<dir>/replay-<seed>`. A signature to hold is refused: every failure is told.
pub fn replay(
    generator: &dyn Generator,
    dir: &Path,
    seed: u64,
    options: &Options,
    say: &mut Say<'_>,
) -> Result<(), Refused> {
    if options.sig.is_some() {
        return Err(Refused::Nothing("a replay tells every failure: --sig is minimise's".into()));
    }
    let run = Recorded::load(dir).map_err(Refused::Io)?;
    let original = Original::load(dir, seed)?;
    let Options { rates, only, cells, stretch, .. } = options;
    let times = options.times.unwrap_or(1);
    let (shape, cells, stretch) = (&original.shape, cells.as_deref(), *stretch);
    let call = Again { seed, shape, times, rates, only, cells, stretch };
    let into = claimed(&dir.join(format!("replay-{}", seed_text(seed))))?;
    let placed = place(generator, &run, &original, &call, &into)?;
    say(format!(
        "{} {} at {}: failed {} of {}",
        original.shape,
        seed_text(seed),
        run.target,
        placed.failed(|_| true),
        placed.calls
    ));
    if original.silent {
        let too = match run.host() {
            Some(program) => format!("read what {program} says of its system"),
            None => format!("a system down at {} fails it so too", run.target),
        };
        say(format!("in the run nothing came back to this call: {too}"));
    }
    let as_the_run = rates.is_empty() && only.is_empty() && cells.is_none() && stretch.is_none();
    if as_the_run && placed.draw != original.draw {
        say("drawn otherwise than in the run (another fuzzer, or other flags):".into());
        say(format!("  then {}", original.draw));
        say(format!("  now  {}", placed.draw));
    }
    rows(&placed).into_iter().for_each(&mut *say);
    say(format!("read {}", placed.dir.join(crate::out::TRIAGE).display()));
    Ok(())
}

/// A tab-separated row per signature of `placed`, with the calls it failed.
fn rows(placed: &Placed) -> Vec<String> {
    let rows = placed.by_signature();
    let title = (!rows.is_empty()).then(|| "sig\tfailed\tcheck\tclause\trule\tstep".to_string());
    let row = |(f, failed): (&crate::out::Finding, usize)| {
        let or_none = |text: &Option<String>| text.clone().unwrap_or_else(|| "-".into());
        let (rule, step) = (or_none(&f.rule), or_none(&f.step));
        format!(
            "{}\t{failed} of {}\t{}\t{}\t{rule}\t{step}",
            f.sig, placed.calls, f.check, f.clause
        )
    };
    title.into_iter().chain(rows.into_iter().map(row)).collect()
}
