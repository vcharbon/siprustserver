//! The writer fed from JSON lines, for a lane whose judge is no Rust test: a
//! `head` line first, then `judged`, `finding`, `record`, `call` and `log`
//! lines in the writer's order (a call's findings and its record before its
//! datagrams).

use std::collections::HashMap;
use std::io::BufReader;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::Value;

use super::finding::{parse_seed, Finding, Section};
use super::log::{read_log, DatagramLine};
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
    /// A joined line of a call-outcome record: its findings
    /// ([`record_findings`]), none when it passed.
    Record(Box<Value>),
    Call {
        seed: Option<String>,
        call_id: String,
        datagrams: Vec<DatagramLine>,
    },
    /// Every call of the whole message log `file` ([`read_log`]), each under
    /// the seed the `record` line of its Call-ID states.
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
    let mut out = Output::new(dir, head.run, commands, keep);
    let mut seeds: HashMap<String, u64> = HashMap::new();
    for (i, text) in lines {
        let at = |e: String| format!("line {}: {e}", i + 1);
        match serde_json::from_str(text).map_err(|e| at(e.to_string()))? {
            Line::Judged { section, check, n } => out.judged(section, &check, n),
            Line::Finding(f) => out.finding(*f).map_err(at)?,
            Line::Record(line) => {
                seeds.extend(seed_of_record(&line));
                record_findings(&line).into_iter().try_for_each(|f| out.finding(f)).map_err(at)?
            }
            Line::Call { seed, call_id, datagrams } => {
                let seed = seed
                    .map(|text| parse_seed(&text).ok_or_else(|| at(format!("seed {text:?}"))))
                    .transpose()?;
                let datagrams = datagrams
                    .into_iter()
                    .map(DatagramLine::datagram)
                    .collect::<Result<_, _>>()
                    .map_err(at)?;
                out.call(Call { seed, call_id, datagrams });
            }
            Line::Log { file } => {
                let failed = |e: String| at(format!("{}: {e}", file.display()));
                let log = std::fs::File::open(&file).map_err(|e| failed(e.to_string()))?;
                for (call_id, datagrams) in read_log(BufReader::new(log)).map_err(failed)? {
                    out.call(Call { seed: seeds.get(&call_id).copied(), call_id, datagrams });
                }
            }
        }
    }
    out.write().map_err(|e| format!("{}: {e}", dir.display()))
}

/// The Call-ID and the seed a joined line of a call-outcome record states.
fn seed_of_record(line: &Value) -> Option<(String, u64)> {
    let call_id = line["record"]["call_id"].as_str()?.to_string();
    Some((call_id, parse_seed(line["seed"].as_str()?)?))
}
