//! A load generator's whole message log read back (loadgen's
//! `--message-records-whole`): one JSON line per datagram of any call and
//! leg, each naming its call by `call_id`, as the call's outcome record does.

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use serde::Deserialize;
use sip_message::payload::Payload;

use super::finding::{Finding, Section};
use super::message::{Datagram, Fault};
use super::record::ACCOUNTING;
use super::writer::{Call, Output};

/// A datagram as [`Datagram`] holds it, its bytes in the lossless
/// [`Payload`] form.
#[derive(Debug, Deserialize)]
pub(super) struct DatagramLine {
    t_ms: u64,
    leg: String,
    src: String,
    dst: String,
    fault: Option<Fault>,
    #[serde(flatten)]
    raw: Payload,
}

impl DatagramLine {
    pub(super) fn datagram(self) -> Result<Datagram, String> {
        Ok(Datagram {
            t_ms: self.t_ms,
            leg: self.leg,
            src: self.src.parse().map_err(|e| format!("src {:?}: {e}", self.src))?,
            dst: self.dst.parse().map_err(|e| format!("dst {:?}: {e}", self.dst))?,
            fault: self.fault,
            raw: self.raw.bytes()?,
        })
    }
}

#[derive(Debug, Deserialize)]
struct LogLine {
    call_id: String,
    #[serde(flatten)]
    datagram: DatagramLine,
}

/// A message log read back.
#[derive(Debug, Default)]
pub struct Logged {
    /// The datagrams of each call, every leg's, in the log's order, by the
    /// Call-ID its lines name.
    pub calls: BTreeMap<String, Vec<Datagram>>,
    /// The lines lost: a last one cut short of its newline.
    pub lost: u64,
}

/// Read `log`; an error names the line.
pub fn read_log(mut log: impl BufRead) -> Result<Logged, String> {
    let mut logged = Logged::default();
    let mut text = Vec::new();
    for n in 1_u64.. {
        let at = |e: String| format!("line {n}: {e}");
        text.clear();
        if log.read_until(b'\n', &mut text).map_err(|e| at(e.to_string()))? == 0 {
            break;
        }
        if text.trim_ascii().is_empty() {
            continue;
        }
        match serde_json::from_slice::<LogLine>(&text) {
            Ok(line) => {
                let datagram = line.datagram.datagram().map_err(at)?;
                logged.calls.entry(line.call_id).or_default().push(datagram);
            }
            Err(_) if !text.ends_with(b"\n") => logged.lost += 1,
            Err(e) => return Err(at(e.to_string())),
        }
    }
    Ok(logged)
}

/// Hand `out` every call of the message log `file`, each under the seed
/// `seeds` gives its Call-ID and with what `judged` finds on its datagrams;
/// the lines the log lost are a finding of [`ACCOUNTING`].
pub(super) fn hand_over(
    out: &mut Output,
    file: &Path,
    seeds: &HashMap<String, u64>,
    mut judged: impl FnMut(&mut Output, &str, &[Datagram]) -> Result<(), String>,
) -> Result<(), String> {
    let failed = |e: String| format!("{}: {e}", file.display());
    let log = File::open(file).map_err(|e| failed(e.to_string()))?;
    let logged = read_log(BufReader::new(log)).map_err(failed)?;
    if logged.lost > 0 {
        out.judged(Section::BlackBox, ACCOUNTING, 0);
        out.finding(Finding {
            check: ACCOUNTING.into(),
            clause: "messages_lost".into(),
            observed: Some(logged.lost.to_string()),
            ..Finding::default()
        })?;
    }
    for (call_id, datagrams) in logged.calls {
        judged(out, &call_id, &datagrams)?;
        out.call(Call { seed: seeds.get(&call_id).copied(), call_id, datagrams });
    }
    Ok(())
}

#[cfg(test)]
#[path = "log_tests.rs"]
mod tests;
