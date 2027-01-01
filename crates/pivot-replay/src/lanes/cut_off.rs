//! Whether the system saw nothing of a cell, which is then the environment's: the first
//! message of its parties had no connection to go on, and nothing came from the system. Any
//! other cell is judged on what the system did, whatever outage it met.

use std::collections::BTreeSet;
use std::net::SocketAddr;

use sip_net_testkit::RecordedSipEntry;

use super::parties::Parties;
use crate::Failure;

/// Why the cell whose SIP is `wire`, its endpoints bound at `bound`, is the environment's;
/// `None` for one the system answers for.
pub fn unseen(
    parties: &Parties,
    wire: &[RecordedSipEntry],
    bound: &BTreeSet<SocketAddr>,
) -> Option<Failure> {
    let RecordedSipEntry { from, to, raw, .. } = wire.first()?;
    let had_none = parties.fabric().log().had_none(*from, raw);
    let is_silent = wire.iter().all(|message| bound.contains(&message.from));
    let line = String::from_utf8_lossy(raw);
    let line = line.lines().next().unwrap_or_default();
    let why = format!("the parties: {from} had no connection to {to} to send {line:?} on");
    (had_none && is_silent).then_some(Failure::Environment(why))
}

#[cfg(test)]
#[path = "cut_off_tests.rs"]
mod tests;
