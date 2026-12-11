//! The writer fed from JSON lines, for a lane whose judge is no Rust test: a
//! `head` line first, then `judged`, `finding`, `record` and `call` lines in
//! the writer's order (a call's findings before its datagrams).

use std::path::Path;

use serde::Deserialize;
use serde_json::Value;
use sip_message::payload::Payload;

use super::finding::{parse_seed, Finding, Section};
use super::message::{Datagram, Fault};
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
}

/// A datagram as [`Datagram`] holds it, its bytes in the lossless
/// [`Payload`] form.
#[derive(Debug, Deserialize)]
struct DatagramLine {
    t_ms: u64,
    leg: String,
    src: String,
    dst: String,
    fault: Option<Fault>,
    #[serde(flatten)]
    raw: Payload,
}

/// Write the run `lines` describe under `dir`; an error names the line.
pub fn ingest(dir: &Path, lines: &str) -> Result<Verdict, String> {
    let mut lines = lines.lines().enumerate().filter(|(_, l)| !l.trim().is_empty());
    let (_, first) = lines.next().ok_or("no head line")?;
    let Head { head } = serde_json::from_str(first).map_err(|e| format!("head line: {e}"))?;
    let keep = if head.keep_all { Keep::All } else { Keep::Failing };
    let commands = Commands { ladder: head.ladder, replay: head.replay };
    let mut out = Output::new(dir, head.run, commands, keep);
    for (i, text) in lines {
        let at = |e: String| format!("line {}: {e}", i + 1);
        match serde_json::from_str(text).map_err(|e| at(e.to_string()))? {
            Line::Judged { section, check, n } => out.judged(section, &check, n),
            Line::Finding(f) => out.finding(*f).map_err(at)?,
            Line::Record(line) => {
                record_findings(&line).into_iter().try_for_each(|f| out.finding(f)).map_err(at)?
            }
            Line::Call { seed, call_id, datagrams } => {
                let seed = seed
                    .map(|text| parse_seed(&text).ok_or_else(|| at(format!("seed {text:?}"))))
                    .transpose()?;
                let datagrams =
                    datagrams.into_iter().map(datagram).collect::<Result<_, _>>().map_err(at)?;
                out.call(Call { seed, call_id, datagrams });
            }
        }
    }
    out.write().map_err(|e| format!("{}: {e}", dir.display()))
}

fn datagram(d: DatagramLine) -> Result<Datagram, String> {
    Ok(Datagram {
        t_ms: d.t_ms,
        leg: d.leg,
        src: d.src.parse().map_err(|e| format!("src {:?}: {e}", d.src))?,
        dst: d.dst.parse().map_err(|e| format!("dst {:?}: {e}", d.dst))?,
        fault: d.fault,
        raw: d.raw.bytes()?,
    })
}
