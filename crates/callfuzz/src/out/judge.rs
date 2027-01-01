//! A load generator's run judged from its directory alone: its outcome
//! records joined to the draws, when the run drew its calls, and the failing
//! calls' datagrams kept from its whole message log.

use std::collections::BTreeMap;
use std::path::Path;

use serde_json::Value;

use super::finding::Section;
use super::log::hand_over;
use super::read::lines;
use super::record::{heard_findings, join_findings, named, record_findings, ACCOUNTING, OUTCOME};
use super::verdict::{Run, Verdict};
use super::writer::{Commands, Keep, Output};
use crate::carried;
use crate::draws::{read_draws, DRAWS};
use crate::failover::FAILOVER_ID;
use crate::heard::{Cost, Line, Outcome, AUDIO, MEDIA};
use crate::join::{join, FaultCosts, Joined};
use crate::rerun::Recorded;
use crate::switched::{breaches, moved, SWITCHED};

/// The run's outcome records, the name loadgen gives them under its
/// `--out-dir`.
pub const RECORDS: &str = "call-outcomes.jsonl";
/// The run's whole message log (loadgen's `--message-records`).
pub const MESSAGE_LOG: &str = "message-log.jsonl";
/// The run's own report, read for the target it called, its wall time and its
/// command.
pub(crate) const LOAD_RESULT: &str = "load-result.json";

/// The command that prints a call's ladder, from a checkout.
const LADDER: &str = "cargo run -q -p callfuzz --bin callfuzz-out -- ladder {dir} {seed}";

/// Judge the run under `dir` and write its four files there: each record of
/// [`RECORDS`] by its ending and its failures, joined to its draw where
/// [`DRAWS`] is there, the calls drawn and never recorded, and where
/// [`AUDIO`] is there what the parties of each call heard, with the system's
/// own [`carried::RECORDS`] where they are there; from [`MESSAGE_LOG`], what a
/// call the system moved to its second destination owed its parties
/// ([`crate::switched`]) and the messages of each failing call. A drawn bound on a call's final
/// is held to with no allowance for the copies the run lost or held. An error
/// names the file, and the line, it could not read.
/// A finding of a seeded call is replayed by `replay`, where a run states it:
/// `{seed}` stands for the seed.
pub fn judge(dir: &Path, replay: Option<&str>) -> Result<Verdict, String> {
    let records: Vec<Value> = lines(&text(dir, RECORDS)?, RECORDS)?;
    let draws = match dir.join(DRAWS) {
        path if path.exists() => Some(read_draws(&path)?),
        _ => None,
    };
    let joined = join(&records, draws.as_ref().unwrap_or(&BTreeMap::new()), FaultCosts::default());
    let commands = Commands {
        ladder: Some(LADDER.into()),
        replay: replay
            .map(str::to_owned)
            .or_else(|| Recorded::load(dir).ok().and_then(|r| r.replay())),
    };
    let mut out = Output::new(dir, run_of(dir, &joined)?, commands, Keep::Failing);
    out.judged(Section::BlackBox, OUTCOME, records.len() as u64);
    for line in &joined.failed {
        record_findings(line).into_iter().try_for_each(|f| out.finding(f))?;
    }
    if let Some(draws) = &draws {
        out.judged(Section::BlackBox, ACCOUNTING, draws.len() as u64);
        join_findings(&joined).into_iter().try_for_each(|f| out.finding(f))?;
        draws.values().for_each(|d| out.drawn(d.seed, &d.desc));
    }
    let lines_of = by_call(&joined);
    if dir.join(AUDIO).exists() {
        let mut heard: Vec<Line> = lines(&text(dir, AUDIO)?, AUDIO)?;
        if dir.join(carried::RECORDS).exists() {
            recorded(&mut heard, &lines(&text(dir, carried::RECORDS)?, carried::RECORDS)?);
        }
        audio(&mut out, &lines_of, &heard)?;
    }
    hand_over(&mut out, &dir.join(MESSAGE_LOG), &joined.seeds(), |out, call_id, sent| {
        let line = lines_of.get(call_id).filter(|line| line["record"]["shape"] == FAILOVER_ID);
        let Some(line) = line.filter(|_| moved(sent)) else { return Ok(()) };
        out.judged(Section::BlackBox, SWITCHED, 1);
        named(SWITCHED, line, &breaches(sent)).into_iter().try_for_each(|f| out.finding(f))
    })?;
    out.write().map_err(|e| format!("{}: {e}", dir.display()))
}

/// Adds to each call of `heard` what the system's `records` misstate of it.
fn recorded(heard: &mut [Line], records: &[carried::Record]) {
    for line in heard {
        if let Some(parties) = &line.carried {
            line.findings.extend(carried::findings(&line.call_id, parties, records));
        }
    }
}

/// The joined line of each call the run recorded, by its Call-ID.
fn by_call(joined: &Joined) -> BTreeMap<&str, &Value> {
    let of_line = |line| -> Option<(&str, &Value)> {
        let line: &Value = line;
        Some((line["record"]["call_id"].as_str()?, line))
    };
    joined.lines.iter().filter_map(of_line).collect()
}

/// The findings of `heard`, each call's audio, the calls that talked long
/// enough to fail those judged. A line of a call the run did not record is refused.
fn audio(
    out: &mut Output,
    recorded: &BTreeMap<&str, &Value>,
    heard: &[Line],
) -> Result<(), String> {
    out.judged(
        Section::BlackBox,
        MEDIA,
        heard.iter().filter(|l| l.talked && !l.too_short).count() as u64,
    );
    for heard in heard {
        let call = &heard.call_id;
        let line =
            recorded.get(call.as_str()).ok_or(format!("{AUDIO}: no record of call {call}"))?;
        heard_findings(line, heard).into_iter().try_for_each(|f| out.finding(f))?;
    }
    Ok(())
}

/// What the run's files state of it: its lane the records' `source`, its
/// calls those recorded and those drawn alone, its faults the copies its
/// records count, its target and wall time those of [`LOAD_RESULT`], unstated
/// without one.
fn run_of(dir: &Path, joined: &Joined) -> Result<Run, String> {
    let report: Value = match dir.join(LOAD_RESULT).exists() {
        true => serde_json::from_str(&text(dir, LOAD_RESULT)?)
            .map_err(|e| format!("{}: {e}", dir.join(LOAD_RESULT).display()))?,
        false => Value::Null,
    };
    let records = || joined.lines.iter().map(|l| &l["record"]);
    let copies = |fault: &str| {
        let n: u64 = records().filter_map(|r| r["faults"][fault].as_u64()).sum();
        (n > 0).then(|| (format!("{fault}_copies"), n))
    };
    let meta = &report["meta"];
    let ran_ms = meta["finishedMs"].as_f64().zip(meta["startedMs"].as_f64());
    let placed = joined.lines.len() as u64;
    Ok(Run {
        lane: records().find_map(|r| r["source"].as_str()).unwrap_or_default().to_string(),
        faults: ["lost", "held"].into_iter().filter_map(copies).collect(),
        sut: meta["target"].as_str().map(str::to_string),
        system_addresses: meta["systemAddresses"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|address| address.as_str().map(str::to_string))
            .collect(),
        asked: placed + joined.undrawn.len() as u64,
        placed,
        wall_s: ran_ms.map_or(0.0, |(end, start)| (end - start) / 1000.0),
        ..Run::default()
    })
}

fn text(dir: &Path, name: &str) -> Result<String, String> {
    let path = dir.join(name);
    std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))
}

#[cfg(test)]
#[path = "judge_tests.rs"]
mod tests;

/// What the changes of the calls of the run under `dir` cost the parties that
/// heard them, a line per kind, then how long what was said was owed no one, how
/// late the generator itself ran, and whether every change was told to keep the
/// bound the run states, if it does and measures any, with how many owed nothing;
/// none where its calls carry no audio.
pub fn costs(dir: &Path) -> Result<Vec<String>, String> {
    if !dir.join(AUDIO).exists() {
        return Ok(Vec::new());
    }
    let heard: Vec<Line> = lines(&text(dir, AUDIO)?, AUDIO)?;
    let costs = Cost::of(heard.iter().flat_map(|call| &call.changes));
    let costs = costs.iter().map(|(kind, cost)| format!("change {kind}: {cost}"));
    let unmeasured = || heard.iter().flat_map(|call| &call.unmeasured_ms);
    let unmeasured = format!(
        "unmeasured: {} offers, one way each, {} ms in all, {} ms at worst",
        unmeasured().count(),
        unmeasured().sum::<u64>(),
        unmeasured().max().unwrap_or(&0)
    );
    let late = |past_ms| heard.iter().filter(|call| call.generator_late_ms > past_ms).count();
    let worst_ms = heard.iter().map(|call| call.generator_late_ms).max().unwrap_or(0);
    let generator = format!(
        "generator: {worst_ms} ms late at worst; over 20 ms in {} calls, over 100 ms in {}",
        late(20),
        late(100)
    );
    let mut measured = heard.iter().filter(|call| !call.changes.is_empty());
    let within_ms = measured.find_map(|call| call.within_ms);
    let changes = heard.iter().flat_map(|call| &call.changes);
    let nothing = changes.filter(|change| change.outcome == Outcome::OwedNothing).count();
    let bound = within_ms.map(|within_ms| {
        let untold: Vec<usize> = heard.iter().map(Line::untold).filter(|n| *n > 0).collect();
        let (changes, calls) = (untold.iter().sum::<usize>(), untold.len());
        match changes {
            0 => format!(
                "bound: every change that owed audio measured against {within_ms} ms; {nothing} \
                 owed nothing"
            ),
            _ => format!(
                "bound: not held to {within_ms} ms: {changes} changes in {calls} calls not \
                 measured, the generator late; {nothing} owed nothing"
            ),
        }
    });
    Ok(costs.chain([unmeasured, generator]).chain(bound).collect())
}
