//! The one writer of a run's four files, whatever lane feeds it: checks
//! declared with what they judged, findings, then each call's datagrams.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};

use serde::Serialize;

use super::finding::{parse_seed, seed_text, signature, strip_counters, Finding, Section};
use super::message::{Datagram, Message};
use super::read::RunFiles;
use super::verdict::{call_of, Run, Verdict};

/// The commands a lane prints a call's ladder and replays it with, each a
/// template: `{dir}` stands for the run's directory, quoted for the shell,
/// `{seed}` for the call's seed. A call without one has its Call-ID, quoted
/// too, in the ladder's, and no replay.
#[derive(Debug, Clone, Default)]
pub struct Commands {
    pub ladder: Option<String>,
    pub replay: Option<String>,
}

/// Which calls `messages.jsonl` keeps.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Keep {
    /// Every call a finding names.
    #[default]
    Failing,
    /// Every call.
    All,
}

/// One call's datagrams, as the lane recorded them.
#[derive(Debug, Clone, Default)]
pub struct Call {
    pub seed: Option<u64>,
    pub call_id: String,
    pub datagrams: Vec<Datagram>,
}

impl Call {
    fn key(&self) -> String {
        self.seed.map(seed_text).unwrap_or_else(|| self.call_id.clone())
    }

    /// The call's lines in time order, each datagram that repeats an earlier
    /// one marked ([`Message::repeat`]).
    fn messages(&self) -> Vec<Message> {
        let seed = self.seed.map(seed_text);
        let mut datagrams: Vec<&Datagram> = self.datagrams.iter().collect();
        datagrams.sort_by_key(|d| d.t_ms);
        let mut crossed = HashSet::new();
        let line = |d: &Datagram| Message::of(seed.as_deref(), &self.call_id, d);
        datagrams
            .into_iter()
            .map(|d| Message { repeat: !crossed.insert((d.src, d.dst, &d.raw)), ..line(d) })
            .collect()
    }
}

/// `text` as one word of a shell command, quoted where the shell would read
/// it as anything else.
pub(crate) fn shell_word(text: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "@%+=:,./-_".contains(c);
    match !text.is_empty() && text.chars().all(plain) {
        true => text.to_string(),
        false => format!("'{}'", text.replace('\'', r"'\''")),
    }
}

/// A run's output under construction. A call's findings come before its
/// datagrams ([`Output::call`]), so a call is known failing when they come.
pub struct Output {
    dir: PathBuf,
    run: Run,
    commands: Commands,
    keep: Keep,
    checks: BTreeMap<String, (Section, u64)>,
    findings: Vec<Finding>,
    failing: BTreeSet<String>,
    /// What each call was drawn as, by the name its findings give it.
    draws: BTreeMap<String, String>,
    kept: Vec<Call>,
}

impl Output {
    /// The output of `run` under `dir`, the run named after `dir`.
    pub fn new(dir: &Path, run: Run, commands: Commands, keep: Keep) -> Self {
        let name = dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        Output {
            dir: dir.to_path_buf(),
            run: Run { run: name, ..run },
            commands,
            keep,
            checks: BTreeMap::new(),
            findings: Vec::new(),
            failing: BTreeSet::new(),
            draws: BTreeMap::new(),
            kept: Vec::new(),
        }
    }

    /// The run's facts, for a lane that knows some only at its end (its wall
    /// time, what it placed).
    pub fn run(&mut self) -> &mut Run {
        &mut self.run
    }

    /// The check `name` of `section` judged `n` more: calls, requests, or
    /// whatever its unit is. A check declared with 0 is a check that ran.
    pub fn judged(&mut self, section: Section, name: &str, n: u64) {
        self.checks.entry(name.to_string()).or_insert((section, 0)).1 += n;
    }

    /// Record `f`, its run, signature and commands filled in, its seed
    /// spelled as every file spells it ([`seed_text`]), its clause, rule and
    /// step stated as its signature reads them, counters stripped
    /// ([`strip_counters`]): one signature, one row of those fields. Its check
    /// must be declared ([`Output::judged`]): a finding no check owns names no
    /// section.
    pub fn finding(&mut self, f: Finding) -> Result<(), String> {
        if !self.checks.contains_key(&f.check) {
            return Err(format!("finding of the undeclared check {:?}", f.check));
        }
        let seed =
            f.seed.as_deref().map(|s| parse_seed(s).map_or_else(|| s.to_string(), seed_text));
        let command = |template: &Option<String>, call: Option<&str>| {
            let dir = shell_word(&self.dir.display().to_string());
            Some(template.as_ref()?.replace("{dir}", &dir).replace("{seed}", call?))
        };
        let call = seed.clone().or_else(|| f.call_id.as_deref().map(shell_word));
        let f = Finding {
            run: self.run.run.clone(),
            sig: signature(&f),
            clause: strip_counters(&f.clause),
            rule: f.rule.as_deref().map(strip_counters),
            step: f.step.as_deref().map(strip_counters),
            ladder: f.ladder.clone().or_else(|| command(&self.commands.ladder, call.as_deref())),
            replay: f.replay.clone().or_else(|| command(&self.commands.replay, seed.as_deref())),
            seed: seed.clone(),
            ..f
        };
        self.failing.extend(call_of(&f).map(str::to_string));
        self.findings.push(f);
        Ok(())
    }

    /// The call of `seed` was drawn as `draw`: stated of every call, passing
    /// or not, it tells what the failing ones have in common
    /// ([`super::Signature::words`]).
    pub fn drawn(&mut self, seed: u64, draw: &str) {
        self.draws.insert(seed_text(seed), draw.to_string());
    }

    /// The datagrams of `call`, kept when a finding names the call or when
    /// [`Keep::All`] keeps every call.
    pub fn call(&mut self, call: Call) {
        if self.keep == Keep::All || self.failing.contains(&call.key()) {
            self.kept.push(call);
        }
    }

    /// Write `verdict.json`, `findings.jsonl`, `messages.jsonl` and
    /// `TRIAGE.md` under the run's directory; the verdict written.
    pub fn write(self) -> std::io::Result<Verdict> {
        let mut messages = Vec::new();
        for call in &self.kept {
            messages.extend(call.messages());
        }
        let verdict = Verdict::of(self.run, &self.checks, &self.findings, &self.draws);
        let files = RunFiles { verdict, findings: self.findings, messages };
        std::fs::create_dir_all(&self.dir)?;
        files.write(&self.dir)?;
        Ok(files.verdict)
    }
}

/// `items` as JSON lines.
pub(super) fn jsonl<T: Serialize>(items: &[T]) -> String {
    items.iter().map(|i| serde_json::to_string(i).map(|l| l + "\n").unwrap_or_default()).collect()
}
