//! A load generator's whole message log read back (loadgen's
//! `--message-records-whole`): one JSON line per datagram of any call and
//! leg, each naming its call by `call_id`, as the call's outcome record does.

use std::collections::BTreeMap;
use std::io::BufRead;

use serde::Deserialize;
use sip_message::payload::Payload;

use super::message::{Datagram, Fault};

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

/// The datagrams of each call of `log`, every leg's, in the log's order, by
/// the Call-ID its lines name; an error names the line.
pub fn read_log(log: impl BufRead) -> Result<BTreeMap<String, Vec<Datagram>>, String> {
    let mut calls: BTreeMap<String, Vec<Datagram>> = BTreeMap::new();
    for (i, text) in log.lines().enumerate() {
        let at = |e: String| format!("line {}: {e}", i + 1);
        let text = text.map_err(|e| at(e.to_string()))?;
        if text.trim().is_empty() {
            continue;
        }
        let line: LogLine = serde_json::from_str(&text).map_err(|e| at(e.to_string()))?;
        calls.entry(line.call_id).or_default().push(line.datagram.datagram().map_err(at)?);
    }
    Ok(calls)
}

#[cfg(test)]
#[path = "log_tests.rs"]
mod tests;
