//! The command a load generator's run was started by, as its report records
//! it, and the same command for one of its calls.

use std::path::Path;

use serde_json::Value;

use crate::draws::DRAWS;
use crate::out::{seed_text, shell_word, LOAD_RESULT, MESSAGE_LOG};

/// The load generator whose calls the fuzzer draws.
pub const GENERATOR: &str = "callfuzz-loadgen";

/// The flags of the run's own output, its calls and their pace, each with
/// whether it takes a value: a replay states its own, or none.
const OWN: [(&str, bool); 15] = [
    ("--out-dir", true),
    ("--records-file", true),
    ("--records-url", true),
    ("--message-records", true),
    ("--message-records-whole", false),
    ("--metrics-addr", true),
    ("--run", true),
    ("--report-interval-secs", true),
    ("--background-record-every", true),
    ("--linger-s", true),
    ("--fuzz-audio", true),
    ("--fuzz-call-seed", true),
    ("--scenario", true),
    ("--cps", true),
    ("--duration", true),
];

/// A run's command and what it resolved.
#[derive(Debug, Clone, PartialEq)]
pub struct Recorded {
    /// The command as typed, its program first.
    argv: Vec<String>,
    /// The address the run called.
    pub target: String,
    cps: f64,
}

/// One call of a run, `times` over.
#[derive(Debug, Clone)]
pub(super) struct Again<'a> {
    pub seed: u64,
    pub shape: &'a str,
    pub times: u32,
    /// The rates stated after the run's own, `<word>=<percent>`.
    pub rates: &'a [String],
    /// The pieces of the draw kept and the cells drawn among, each in place of
    /// the run's own where it is stated.
    pub only: &'a [String],
    pub cells: Option<&'a str>,
}

impl Recorded {
    /// The command of the run under `dir`, from its `load-result.json`.
    pub fn load(dir: &Path) -> Result<Self, String> {
        let path = dir.join(LOAD_RESULT);
        let at = |e: String| format!("{}: {e}", path.display());
        let text = std::fs::read_to_string(&path).map_err(|e| at(e.to_string()))?;
        let report: Value = serde_json::from_str(&text).map_err(|e| at(e.to_string()))?;
        Self::of(&report["meta"]).ok_or_else(|| at("it states no command".into()))
    }

    fn of(meta: &Value) -> Option<Self> {
        let argv: Vec<String> = serde_json::from_value(meta["commandLine"].clone()).ok()?;
        (!argv.is_empty()).then(|| Recorded {
            argv,
            target: meta["target"].as_str().unwrap_or("an address it does not state").into(),
            cps: meta["cps"].as_f64().filter(|cps| *cps > 0.0).unwrap_or(1.0),
        })
    }

    /// Whether the run's calls have seeds: the [`GENERATOR`] placed them.
    fn fuzzed(&self) -> bool {
        Path::new(&self.argv[0]).file_stem().is_some_and(|name| name == GENERATOR)
    }

    /// The `callfuzz-out replay` of a call of the run, by the reader beside
    /// the generator the command names: a template of the call's `{seed}` and
    /// the run's `{dir}` ([`crate::out::Commands`]). None where no seed drew
    /// the calls.
    pub fn replay(&self) -> Option<String> {
        let reader = Path::new(&self.argv[0]).with_file_name("callfuzz-out");
        let reader = shell_word(&reader.display().to_string());
        self.fuzzed().then(|| format!("{reader} replay {{dir}} {{seed}}"))
    }

    /// The arguments that place `call` alone, everything it writes under
    /// `dir`: the run's own but the flags of [`OWN`].
    pub(super) fn again(&self, call: &Again<'_>, dir: &Path) -> Result<Vec<String>, String> {
        if !self.fuzzed() {
            return Err(format!(
                "{} drew no call from a seed: only {GENERATOR} does",
                self.argv[0]
            ));
        }
        let (mut kept, mut mix, mut talks) = (Vec::new(), None, false);
        let restated =
            [("--fuzz-only", !call.only.is_empty()), ("--fuzz-cells", call.cells.is_some())];
        let mut args = self.argv[1..].iter();
        while let Some(arg) = args.next() {
            let (flag, stated) = match arg.split_once('=') {
                Some((flag, value)) => (flag, Some(value.to_string())),
                None => (arg.as_str(), None),
            };
            let own = OWN.iter().find(|(own, _)| *own == flag).map(|(_, valued)| *valued);
            let Some(valued) = own.or(restated.contains(&(flag, true)).then_some(true)) else {
                kept.push(arg.clone());
                continue;
            };
            let value = stated.or_else(|| valued.then(|| args.next().cloned()).flatten());
            talks |= flag == "--fuzz-audio";
            let of_shape = |spec: &String| spec.split('=').next() == Some(call.shape);
            mix = mix.or(value.filter(|spec| flag == "--scenario" && of_shape(spec)));
        }
        let (cps, duration) = pace(call.times, self.cps);
        let under = |name: &str| dir.join(name).display().to_string();
        let own = [
            ("--scenario", mix.unwrap_or_else(|| format!("{}=1", call.shape))),
            ("--fuzz-call-seed", seed_text(call.seed)),
            ("--cps", cps.to_string()),
            ("--duration", duration.to_string()),
            ("--background-record-every", "1".to_string()),
            ("--metrics-addr", "127.0.0.1:0".to_string()),
            ("--message-records", under(MESSAGE_LOG)),
            ("--out-dir", dir.display().to_string()),
        ];
        kept.extend(own.into_iter().flat_map(|(flag, value)| [flag.to_string(), value]));
        kept.push("--message-records-whole".to_string());
        if talks {
            kept.extend(["--fuzz-audio".to_string(), dir.display().to_string()]);
        }
        let stated = [("--fuzz-rate", call.rates), ("--fuzz-only", call.only)];
        for (flag, values) in stated {
            kept.extend(values.iter().flat_map(|value| [flag.to_string(), value.clone()]));
        }
        kept.extend(
            call.cells.iter().flat_map(|cells| ["--fuzz-cells", cells]).map(str::to_string),
        );
        Ok(kept)
    }
}

/// The command line that runs `generator` with `args`, its draws written
/// under `dir`.
pub(super) fn typed(generator: &Path, args: &[String], dir: &Path) -> String {
    let draws = dir.join(DRAWS).display().to_string();
    let program = generator.display().to_string();
    let words = std::iter::once(&program).chain(args).map(|word| shell_word(word));
    format!("CALLFUZZ_DRAWS={} {}", shell_word(&draws), words.collect::<Vec<_>>().join(" "))
}

/// The rate and the whole seconds that offer `times` calls, no faster than
/// `cps`: the rate rounded down to a thousandth, the generator's own step, so
/// that no call more fits.
fn pace(times: u32, cps: f64) -> (f64, u64) {
    let seconds = (f64::from(times) / cps).ceil().max(1.0);
    ((f64::from(times) * 1000.0 / seconds).floor() / 1000.0, seconds as u64)
}
