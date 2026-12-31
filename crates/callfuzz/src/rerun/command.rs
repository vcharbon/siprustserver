//! The command a load generator's run was started by, as its report records
//! it, and the same command for one of its calls.

use std::path::Path;

use serde_json::Value;

use super::program::is_generator;
use crate::draws::DRAWS;
use crate::out::{seed_text, shell_word, LOAD_RESULT, MESSAGE_LOG};
use crate::Stretch;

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
    (TALKS, true),
    ("--fuzz-call-seed", true),
    ("--scenario", true),
    ("--cps", true),
    ("--duration", true),
];

/// The flag that has the parties of a run's calls talk.
pub(super) const TALKS: &str = "--fuzz-audio";

/// The network faults a run states by a flag of their word, each of which a
/// replay takes away by a rate of 0.
const FAULTS: [&str; 4] = [LOSS, "dup-rate", "late-rate", "echo-rate"];
/// The one of them an entry of the mix may state too, by its token `drop`.
const LOSS: &str = "drop-rate";
/// The rate of that token alone, where the run's flag states none.
const LOSS_UNSTATED: &str = "0.001";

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
    /// The rates stated after the run's own, `<word>=<percent>`; one that
    /// [`takes_a_fault_away`] takes the place of the run's flag, and of the
    /// loss the shape's entry of the mix states.
    pub rates: &'a [String],
    /// The pieces of the draw kept and the cells drawn among, each in place of
    /// the run's own where it is stated.
    pub only: &'a [String],
    pub cells: Option<&'a str>,
    /// What the call is drawn out by, in place of the run's own.
    pub stretch: Option<Stretch>,
}

impl Recorded {
    #[cfg(test)]
    pub(super) fn started_by(argv: &[&str]) -> Self {
        let argv = argv.iter().map(|word| word.to_string()).collect();
        Recorded { argv, target: "192.0.2.5:5060".into(), cps: 1.0 }
    }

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

    /// The [`FAULTS`] the run states above 0 for the calls of `shape`, each
    /// `<word>=<rate>`, without those `rates` takes away. The loss of the
    /// shape's own entry of the mix stands over the run's flag.
    pub(super) fn faults(&self, shape: &str, rates: &[String]) -> Vec<String> {
        let above_0 = |rate: &&str| rate.parse::<f64>().is_ok_and(|rate| rate > 0.0);
        let typed = |word: &'static str| self.values(word).next().filter(above_0);
        let entry = self.values("scenario").find(|spec| shape_of(spec) == shape);
        let mixed = entry.and_then(|spec| spec.split(',').skip(1).find_map(loss_token));
        let stated = |word: &'static str| {
            let rate = match mixed.filter(|_| word == LOSS) {
                Some(Some(rate)) => Some(rate).filter(above_0),
                Some(None) => typed(word).or(Some(LOSS_UNSTATED)),
                None => typed(word),
            }?;
            (!rates.contains(&without(word))).then(|| format!("{word}={rate}"))
        };
        FAULTS.into_iter().filter_map(stated).collect()
    }

    /// Each value the command states for the flag of `word`.
    fn values<'a>(&'a self, word: &'a str) -> impl Iterator<Item = &'a str> {
        let args = self.argv.iter().enumerate().filter(move |(_, arg)| flag_of(arg) == Some(word));
        args.filter_map(|(n, arg)| match arg.split_once('=') {
            Some((_, value)) => Some(value),
            None => self.argv.get(n + 1).map(String::as_str),
        })
    }

    /// The program the command starts with, as typed.
    pub(super) fn word(&self) -> &str {
        &self.argv[0]
    }

    /// The program of the run where that hosts the system under test itself:
    /// it runs on a lane, `--lane`, and calls no address.
    pub(super) fn host(&self) -> Option<&str> {
        self.values("lane").next().map(|_| self.word())
    }

    /// Why the run's calls have no seed, by its command: it is not of the
    /// [`GENERATOR`](super::GENERATOR), whose mix may be in its profile alone,
    /// states no flag of the fuzzer's and places no shape of its.
    pub(super) fn seeded(&self) -> Result<(), String> {
        let flag = |arg: &String| arg.starts_with("--fuzz-");
        let drawn = self.values("scenario").any(|spec| shape_of(spec).starts_with("fz_"));
        let word = self.word();
        if is_generator(word) || drawn || self.argv[1..].iter().any(flag) {
            return Ok(());
        }
        Err(format!("{word} drew no call from a seed: its command states no --fuzz- flag"))
    }

    /// The `callfuzz-out replay` of a call of the run, by the reader beside
    /// the generator the command names, or this one where another program
    /// placed the calls: a template of the call's `{seed}` and the run's
    /// `{dir}` ([`crate::out::Commands`]). None where no seed drew the calls.
    pub fn replay(&self) -> Option<String> {
        let reader = match is_generator(self.word()) {
            true => Path::new(self.word()).with_file_name(READER).display().to_string(),
            false => reader(),
        };
        let replay = format!("{} replay {{dir}} {{seed}}", shell_word(&reader));
        self.seeded().ok().map(|()| replay)
    }

    /// The arguments that place `call` alone, everything it writes under
    /// `dir`: the run's own but the flags of [`OWN`].
    pub(super) fn again(&self, call: &Again<'_>, dir: &Path) -> Result<Vec<String>, String> {
        self.seeded()?;
        let (mut kept, mut mix, mut talks) = (Vec::new(), None, false);
        let restated = [
            ("--fuzz-only", !call.only.is_empty()),
            ("--fuzz-cells", call.cells.is_some()),
            ("--fuzz-stretch", call.stretch.is_some()),
        ];
        let mut args = self.argv[1..].iter();
        while let Some(arg) = args.next() {
            let (flag, stated) = match arg.split_once('=') {
                Some((flag, value)) => (flag, Some(value.to_string())),
                None => (arg.as_str(), None),
            };
            let fault = call
                .rates
                .iter()
                .any(|rate| takes_a_fault_away(rate) && flag_of(flag) == Some(word_of(rate)));
            let own = OWN.iter().find(|(own, _)| *own == flag).map(|(_, valued)| *valued);
            let restated = fault || restated.contains(&(flag, true));
            let Some(valued) = own.or(restated.then_some(true)) else {
                kept.push(arg.clone());
                continue;
            };
            let value = stated.or_else(|| valued.then(|| args.next().cloned()).flatten());
            talks |= flag == TALKS;
            let of_shape = |spec: &String| shape_of(spec) == call.shape;
            mix = mix.or(value.filter(|spec| flag == "--scenario" && of_shape(spec)));
        }
        if call.rates.contains(&without(LOSS)) {
            mix = mix.map(|spec| lossless(&spec));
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
            kept.extend([TALKS.to_string(), dir.display().to_string()]);
        }
        kept.extend(call.rates.iter().flat_map(|rate| {
            if takes_a_fault_away(rate) {
                [format!("--{}", word_of(rate)), "0".to_string()]
            } else {
                ["--fuzz-rate".to_string(), rate.clone()]
            }
        }));
        kept.extend(call.only.iter().flat_map(|word| ["--fuzz-only".to_string(), word.clone()]));
        kept.extend(
            call.cells.iter().flat_map(|cells| ["--fuzz-cells", cells]).map(str::to_string),
        );
        let stretch = call.stretch.iter();
        kept.extend(stretch.flat_map(|by| ["--fuzz-stretch".to_string(), by.to_string()]));
        Ok(kept)
    }
}

/// The reader's name.
const READER: &str = "callfuzz-out";

/// The reader as this process was started, or its bare name where this process
/// is another program.
pub(super) fn reader() -> String {
    let own = std::env::args().next();
    let is_reader = |own: &String| Path::new(own).file_stem().is_some_and(|name| name == READER);
    own.filter(is_reader).unwrap_or_else(|| READER.into())
}

/// The shape an entry of the mix places, `<shape>[=<weight>][,<token>]...`.
fn shape_of(spec: &str) -> &str {
    spec.split(['=', ',']).next().unwrap_or(spec)
}

/// The rate of the loss the `token` of a mix entry states, if it states one.
fn loss_token(token: &str) -> Option<Option<&str>> {
    let token = token.trim();
    match token.strip_prefix("drop") {
        Some("") => Some(None),
        Some(rate) => rate.strip_prefix('=').map(Some),
        None => None,
    }
}

/// The entry `spec` of the mix without the loss it states.
fn lossless(spec: &str) -> String {
    let kept = |(n, token): &(usize, &str)| *n == 0 || loss_token(token).is_none();
    let kept: Vec<&str> = spec.split(',').enumerate().filter(kept).map(|(_, t)| t).collect();
    kept.join(",")
}

/// The rate that takes `fault` away, one of [`FAULTS`] at whatever rate.
pub(super) fn without(fault: &str) -> String {
    format!("{}=0", word_of(fault))
}

/// Whether `rate` is one of [`FAULTS`] at 0.
pub(super) fn takes_a_fault_away(rate: &str) -> bool {
    rate.strip_suffix("=0").is_some_and(|word| FAULTS.contains(&word))
}

/// The word of `arg`, a flag, without the value it may carry.
fn flag_of(arg: &str) -> Option<&str> {
    arg.strip_prefix("--").map(word_of)
}

/// The word of a rate `<word>=<percent>`.
fn word_of(rate: &str) -> &str {
    rate.split('=').next().unwrap_or(rate)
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
