//! One call of a run, placed `times` over: how many of them failed, and how.

use std::path::Path;

use super::command::{Again, Recorded};
use super::place::{free, place, Original, Placed};
use super::Refused;
use crate::out::seed_text;

/// What a replay is asked beside its call.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Options {
    pub times: Option<u32>,
    /// Rates stated after the run's own, `<word>=<percent>`.
    pub rates: Vec<String>,
}

impl Options {
    /// Reads `--times <n>` and, repeatable, `--fuzz-rate <word>=<percent>`.
    pub fn parse(args: &[&str]) -> Result<Self, String> {
        let mut options = Options::default();
        for pair in args.chunks(2) {
            match pair {
                ["--times", n] => match n.parse() {
                    Ok(n) if n > 0 => options.times = Some(n),
                    _ => return Err(format!("--times {n:?} is no number of calls")),
                },
                ["--fuzz-rate", rate] => {
                    crate::FuzzConfig::default().rates.state(rate)?;
                    options.rates.push(rate.to_string());
                }
                _ => return Err(format!("unknown arguments {pair:?}")),
            }
        }
        Ok(options)
    }
}

/// The lines telling how the call of `seed` of the run under `dir` fares when
/// `generator` places it again, once unless `options` says more, in one run
/// under `<dir>/replay-<seed>`.
pub fn replay(
    generator: &Path,
    dir: &Path,
    seed: u64,
    options: &Options,
) -> Result<Vec<String>, Refused> {
    let run = Recorded::load(dir).map_err(Refused::Io)?;
    let original = Original::load(dir, seed)?;
    let (times, rates) = (options.times.unwrap_or(1), &options.rates[..]);
    let call = Again { seed, shape: &original.shape, times, rates };
    let into = free(dir.join(format!("replay-{}", seed_text(seed))));
    let placed = place(generator, &run, &original, &call, &into)?;
    let mut lines = vec![format!(
        "{} {} at {}: failed {} of {}",
        original.shape,
        seed_text(seed),
        run.target,
        placed.failed(|_| true),
        placed.calls
    )];
    if original.silent {
        lines.push(format!(
            "in the run nothing came back to this call: a system down at {} fails it so too",
            run.target
        ));
    }
    if rates.is_empty() && placed.draw != original.draw {
        lines.push("drawn otherwise than in the run (another fuzzer, or other flags):".into());
        lines.extend([format!("  then {}", original.draw), format!("  now  {}", placed.draw)]);
    }
    lines.extend(rows(&placed));
    lines.push(format!("read {}", placed.dir.join(crate::out::TRIAGE).display()));
    Ok(lines)
}

/// A tab-separated row per signature of `placed`, with the calls it failed.
pub(super) fn rows(placed: &Placed) -> Vec<String> {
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
