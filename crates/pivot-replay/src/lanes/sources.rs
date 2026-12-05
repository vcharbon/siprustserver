//! The per-side source check of a two-sided system (`super::sides`) as a
//! verdict failure: each request the system sent a scripted endpoint and one
//! of the cell's legs claimed came from the address and port the system takes
//! SIP at on that endpoint's side, so a system serving one address for both
//! sides fails the cell, and so does one sending from its side's IP on another
//! port. Read off the binder's recording, where an arrival from outside the
//! recorded binds carries the datagram's source and the endpoint socket it
//! reached; a datagram no leg claimed is the run's own unexpected arrival.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

use pivot_schema::bundle::{Dir, Failure, RecordedMessage, RunVerdict};
use pivot_schema::PivotV3;
use sip_net_testkit::RecordedSipEntry;

use super::sides::Sides;

/// The verdict site a request from the other side's address is charged to.
pub const SITE: &str = "per-side source";

/// Fails `verdict` once per side that took a request the system sent from
/// another address than that side's: each request of `entries` (the
/// binder's recording) that reached one of `addrs` (endpoint id → its bound
/// socket) from outside the recorded binds and whose bytes are among
/// `claimed`, the arrivals the cell's legs recorded.
pub fn record(
    sides: &Sides,
    addrs: &BTreeMap<String, SocketAddr>,
    entries: &[RecordedSipEntry],
    claimed: &BTreeSet<&[u8]>,
    verdict: &mut RunVerdict,
) {
    let endpoint_at: BTreeMap<SocketAddr, &str> =
        addrs.iter().map(|(id, addr)| (*addr, id.as_str())).collect();
    let mut breaches: BTreeMap<SocketAddr, Vec<String>> = BTreeMap::new();
    let judged = entries.iter().filter(|e| e.from_lane.is_none() && claimed.contains(&e.raw[..]));
    for entry in judged {
        let Some(method) = sip_message::sniff::req_method(&entry.raw) else { continue };
        let Some(endpoint) = endpoint_at.get(&entry.to) else { continue };
        let expected = sides.side_of(endpoint);
        if entry.from != expected {
            breaches
                .entry(expected)
                .or_default()
                .push(format!("{method} to {endpoint} from {}", entry.from));
        }
    }
    for (expected, seen) in breaches {
        verdict.fail(Failure::CheckFailed {
            site: SITE.into(),
            field: "request.source".into(),
            op: "eq".into(),
            expected: expected.to_string(),
            observed: seen.join("; "),
        });
    }
}

/// The arrivals `document`'s legs claimed: the bytes of each message their
/// `ladders` (leg id → its recording) record as arriving.
pub fn claimed<'l>(
    document: &PivotV3,
    ladders: &'l BTreeMap<String, Vec<RecordedMessage>>,
) -> BTreeSet<&'l [u8]> {
    document
        .legs
        .iter()
        .filter_map(|leg| ladders.get(&leg.id))
        .flatten()
        .filter(|message| message.dir == Dir::In)
        .map(RecordedMessage::wire)
        .collect()
}

#[cfg(test)]
#[path = "sources_tests.rs"]
mod tests;
