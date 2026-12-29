//! The writer fed from JSON lines, for a lane whose judge is no Rust test: a
//! `head` line first, then `judged`, `finding`, `record`, `call` and `log`
//! lines in the writer's order: a call's findings and its record before its
//! datagrams, so every one of them before a `log`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::Value;

use super::finding::{parse_seed, Finding, Section};
use super::log::{hand_over, DatagramLine};
use super::record::record_findings;
use super::verdict::{Run, Verdict};
use super::writer::{Call, Commands, Keep, Output};

/// The first line: the run, the lane's command templates
/// ([`Commands`]) and whether every call's datagrams are kept.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Head {
    head: HeadFields,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HeadFields {
    run: Run,
    ladder: Option<String>,
    replay: Option<String>,
    #[serde(default)]
    keep_all: bool,
}

/// Every later line, tagged by its one key.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Line {
    Judged {
        section: Section,
        check: String,
        n: u64,
    },
    Finding(Box<Finding>),
    /// A joined line of a call-outcome record ([`crate::Joined::lines`]): its
    /// findings ([`record_findings`]), none when it passed.
    Record(Box<Value>),
    Call {
        seed: Option<String>,
        call_id: String,
        datagrams: Vec<DatagramLine>,
    },
    /// Every call of the whole message log `file` ([`super::read_log`]), each
    /// under the seed the `record` or `finding` line of its Call-ID states.
    Log {
        file: PathBuf,
    },
}

/// Write the run `lines` describe under `dir`; an error names the line.
pub fn ingest(dir: &Path, lines: &str) -> Result<Verdict, String> {
    let mut lines = lines.lines().enumerate().filter(|(_, l)| !l.trim().is_empty());
    let (_, first) = lines.next().ok_or("no head line")?;
    let Head { head } = serde_json::from_str(first).map_err(|e| format!("head line: {e}"))?;
    let keep = if head.keep_all { Keep::All } else { Keep::Failing };
    let commands = Commands { ladder: head.ladder, replay: head.replay };
    let mut fed = Fed {
        out: Output::new(dir, head.run, commands, keep),
        seeds: HashMap::new(),
        logged_at: None,
    };
    for (i, text) in lines {
        let at = |e: String| format!("line {}: {e}", i + 1);
        let line = serde_json::from_str(text).map_err(|e| at(e.to_string()))?;
        fed.take(i + 1, line).map_err(at)?;
    }
    fed.out.write().map_err(|e| format!("{}: {e}", dir.display()))
}

/// The lines taken so far.
struct Fed {
    out: Output,
    /// The seed of each call a line named with one, by its Call-ID.
    seeds: HashMap<String, u64>,
    /// The line of the last `log`.
    logged_at: Option<usize>,
}

impl Fed {
    fn take(&mut self, n: usize, line: Line) -> Result<(), String> {
        match line {
            Line::Judged { section, check, n } => self.out.judged(section, &check, n),
            Line::Finding(f) => {
                self.before_the_log("finding")?;
                self.name(f.call_id.as_deref(), f.seed.as_deref());
                self.out.finding(*f)?;
            }
            Line::Record(line) => {
                self.before_the_log("record")?;
                let record = line["record"].as_object().ok_or(
                    "a record line with no `record` in it: {\"record\": {\"record\": <the \
                     call-outcome record>, \"seed\": …}}",
                )?;
                self.name(record.get("call_id").and_then(Value::as_str), line["seed"].as_str());
                let seed = line["seed"].as_str().and_then(parse_seed);
                if let Some((seed, draw)) = seed.zip(line["draw"].as_str()) {
                    self.out.drawn(seed, draw);
                }
                record_findings(&line).into_iter().try_for_each(|f| self.out.finding(f))?;
            }
            Line::Call { seed, call_id, datagrams } => {
                let seed = seed
                    .map(|text| parse_seed(&text).ok_or_else(|| format!("seed {text:?}")))
                    .transpose()?;
                let datagrams =
                    datagrams.into_iter().map(DatagramLine::datagram).collect::<Result<_, _>>()?;
                self.out.call(Call { seed, call_id, datagrams });
            }
            Line::Log { file } => {
                hand_over(&mut self.out, &file, &self.seeds, |_, _, _| Ok(()))?;
                self.logged_at = Some(n);
            }
        }
        Ok(())
    }

    /// Refuse a line of `kind` once a `log` was taken: the log's calls are
    /// kept or left out by the findings that came before it.
    fn before_the_log(&self, kind: &str) -> Result<(), String> {
        match self.logged_at {
            Some(n) => Err(format!("a {kind} after the log of line {n}: put the log last")),
            None => Ok(()),
        }
    }

    fn name(&mut self, call_id: Option<&str>, seed: Option<&str>) {
        if let Some((call_id, seed)) = call_id.zip(seed.and_then(parse_seed)) {
            self.seeds.insert(call_id.to_string(), seed);
        }
    }
}
