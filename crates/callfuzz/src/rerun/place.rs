//! A call of a run placed again by the load generator, and judged.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{BufReader, ErrorKind};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::Value;

use super::command::{Again, Recorded, TALKS};
use super::Refused;
use crate::draws::{read_draws, DRAWS};
use crate::heard::AUDIO;
use crate::out::{
    by_call_id, judge, read_log, Finding, Logged, Message, RunFiles, MESSAGE_LOG, RECORDS,
};

/// What the generator says as it runs, under the directory it writes.
const GENERATOR_LOG: &str = "loadgen.log";

/// A load generator that places the calls the fuzzer draws.
pub trait Generator {
    /// Its program, as a command line names it.
    fn program(&self) -> &Path;

    /// Run it with `args` to its end, its draws written under `dir`, which is
    /// there.
    fn run(&self, args: &[String], dir: &Path) -> Result<(), Refused>;
}

/// The program of this path.
impl Generator for PathBuf {
    fn program(&self) -> &Path {
        self
    }

    fn run(&self, args: &[String], dir: &Path) -> Result<(), Refused> {
        let log_path = dir.join(GENERATOR_LOG);
        let log = File::create(&log_path).map_err(|e| unread(&log_path, e))?;
        let status = Command::new(self)
            .args(args)
            .env("CALLFUZZ_DRAWS", dir.join(DRAWS))
            .stdin(Stdio::null())
            .stderr(log.try_clone().map_err(|e| unread(&log_path, e))?)
            .stdout(log)
            .status()
            .map_err(|e| unread(self, e))?;
        if status.success() {
            return Ok(());
        }
        Err(Refused::Io(format!(
            "{} ended with {status}: read {}",
            self.display(),
            log_path.display()
        )))
    }
}

fn unread(path: &Path, e: std::io::Error) -> Refused {
    Refused::Io(format!("{}: {e}", path.display()))
}

/// A call as the run placed it.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Original {
    pub shape: String,
    pub draw: String,
    /// It failed with nothing coming back to its caller.
    pub silent: bool,
}

impl Original {
    /// The call of `seed` in the run under `dir`, from its draws and its
    /// records.
    pub(super) fn load(dir: &Path, seed: u64) -> Result<Self, Refused> {
        let draws = read_draws(&dir.join(DRAWS)).map_err(Refused::Io)?;
        let drawn = draws.into_values().find(|d| d.seed == seed).ok_or_else(|| {
            Refused::Nothing(format!("the run {} drew no call of that seed", dir.display()))
        })?;
        let path = dir.join(RECORDS);
        let text = std::fs::read_to_string(&path)
            .map_err(|e| Refused::Io(format!("{}: {e}", path.display())))?;
        let shape = text
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .find(|record| record["call_id"].as_str() == Some(&drawn.call_id))
            .and_then(|record| record["shape"].as_str().map(str::to_string));
        let shape = shape.ok_or_else(|| {
            Refused::Nothing(format!("{}: no record of call {}", path.display(), drawn.call_id))
        })?;
        let files = RunFiles::load(dir).ok();
        let kept = files.iter().flat_map(|files| files.messages_of(&drawn.call_id));
        let kept: Vec<&Message> = kept.collect();
        let silent = !kept.is_empty() && !answered(kept);
        Ok(Original { shape, draw: drawn.desc, silent })
    }
}

/// The calls of one run of the generator, judged.
#[derive(Debug, Clone)]
pub(super) struct Placed {
    pub dir: PathBuf,
    pub calls: u64,
    pub findings: Vec<Finding>,
    /// What the first of them was drawn as.
    pub draw: String,
}

impl Placed {
    /// The distinct calls the findings `of` keeps name, by Call-ID: they are
    /// all of one seed.
    pub(super) fn failed(&self, of: impl Fn(&Finding) -> bool) -> usize {
        let calls = self.findings.iter().filter(|f| of(f)).filter_map(|f| f.call_id.as_deref());
        calls.collect::<BTreeSet<_>>().len()
    }

    /// Every datagram of its calls.
    pub(super) fn log(&self) -> Result<Logged, Refused> {
        let path = self.dir.join(MESSAGE_LOG);
        let file = File::open(&path).map_err(|e| unread(&path, e))?;
        let at = |e: String| Refused::Io(format!("{}: {e}", path.display()));
        read_log(BufReader::new(file)).map_err(at)
    }

    /// The calls that show `sig` behind nothing but failures of `usual`, and
    /// those that show it behind another.
    pub(super) fn showing(&self, sig: &str, usual: &BTreeSet<String>) -> (usize, usize) {
        let mut counts = (0, 0);
        for call in by_call_id(&self.findings).into_values() {
            let mut ahead = call.findings.iter().take_while(|f| f.sig != sig);
            let as_usual = ahead.all(|f| usual.contains(&f.sig));
            if call.findings.iter().any(|f| f.sig == sig) {
                *(if as_usual { &mut counts.0 } else { &mut counts.1 }) += 1;
            }
        }
        counts
    }

    /// One finding of each signature, with the calls that show it, most first.
    pub(super) fn by_signature(&self) -> Vec<(&Finding, usize)> {
        let first: BTreeMap<&str, &Finding> =
            self.findings.iter().rev().map(|f| (f.sig.as_str(), f)).collect();
        let mut rows: Vec<_> =
            first.into_iter().map(|(sig, f)| (f, self.failed(|f| f.sig == sig))).collect();
        rows.sort_by_key(|(_, calls)| std::cmp::Reverse(*calls));
        rows
    }
}

/// Run `generator` for `call` under the command of `run`, everything it writes
/// in the directory `dir`, and judge it. Nothing coming back is a failure
/// of the call where `original` met the same silence, else nobody answering.
/// Audio asked for and not written is refused: no call would fail by it.
pub(super) fn place(
    generator: &dyn Generator,
    run: &Recorded,
    original: &Original,
    call: &Again<'_>,
    dir: &Path,
) -> Result<Placed, Refused> {
    let args = run.again(call, dir).map_err(Refused::Nothing)?;
    std::fs::create_dir_all(dir).map_err(|e| unread(dir, e))?;
    generator.run(&args, dir)?;
    if args.iter().any(|arg| arg == TALKS) && !dir.join(AUDIO).exists() {
        let program = generator.program().display();
        let why = format!("{program} was asked for the calls' audio and wrote none");
        return Err(Refused::Io(format!("{}: {why}", dir.join(AUDIO).display())));
    }
    let verdict = judge(dir, None).map_err(Refused::Io)?;
    let RunFiles { findings, messages, .. } = RunFiles::load(dir).map_err(Refused::Io)?;
    let calls = verdict.run.asked;
    let draws = read_draws(&dir.join(DRAWS)).map_err(Refused::Io)?;
    let draw = draws.into_values().next().map(|d| d.desc).unwrap_or_default();
    let placed = Placed { dir: dir.to_path_buf(), calls, findings, draw };
    let passed = placed.failed(|_| true) < usize::try_from(calls).unwrap_or(usize::MAX);
    if !original.silent && !passed && !answered(&messages) {
        return Err(Refused::Nothing(unanswered(run, dir)));
    }
    Ok(placed)
}

/// That no call of `run` placed again under `dir` was answered, and what to do.
pub(super) fn unanswered(run: &Recorded, dir: &Path) -> String {
    match run.host() {
        Some(program) => format!(
            "the system that {program} hosts answers nothing: read what the program says in {}",
            dir.join(GENERATOR_LOG).display()
        ),
        None => format!(
            "nobody answers at {}: start the system under test there (the calls: {})",
            run.target,
            dir.display()
        ),
    }
}

/// Whether anything came back where the first of `messages` was sent from:
/// the caller's address, which its calls share.
pub(super) fn answered<'a>(messages: impl IntoIterator<Item = &'a Message>) -> bool {
    let mut messages = messages.into_iter();
    messages.next().is_some_and(|first| messages.any(|m| m.dst == first.src))
}

/// `dir`, then `dir-2`, `dir-3` …
fn names(dir: &Path) -> impl Iterator<Item = PathBuf> + '_ {
    let name = dir.file_name().unwrap_or_default().to_string_lossy().into_owned();
    let nth = move |n: u32| dir.with_file_name(format!("{name}-{n}"));
    std::iter::once(dir.to_path_buf()).chain((2..).map(nth))
}

/// The first of `dir`, `dir-2`, `dir-3` … that is not there, for a command to
/// name.
pub(super) fn free(dir: &Path) -> PathBuf {
    names(dir).find(|dir| !dir.exists()).unwrap_or_else(|| dir.to_path_buf())
}

/// The same, made for the caller alone: two that claim at once get two.
pub(super) fn claimed(dir: &Path) -> Result<PathBuf, Refused> {
    for dir in names(dir) {
        match std::fs::create_dir(&dir) {
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            made => return made.map(|()| dir.clone()).map_err(|e| unread(&dir, e)),
        }
    }
    Err(Refused::Io(format!("{}: every name of it is taken", dir.display())))
}
