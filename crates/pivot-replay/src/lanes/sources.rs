//! The per-side source check of a two-sided system (`super::sides`) as a
//! verdict failure: each request the system sent a scripted endpoint and the
//! run recorded came from the address and port the system takes SIP at on
//! that endpoint's side, so a system serving one address for both sides fails
//! the cell, and so does one sending from its side's IP on another port. Read
//! off a recording of the wire, a hosted lane's binder or a simulated lane's
//! fabric, where each datagram carries its source and the endpoint socket it
//! reached; the system's are those from no endpoint's socket. A datagram the
//! run never took (one arriving after its settle window) is not judged. A
//! connection the system opened comes from its side's IP on a port of its own
//! choosing; one the party opened, from the address the party dialled.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

use pivot_schema::bundle::{Dir, Failure, RecordedMessage, RunVerdict};
use sip_net_testkit::RecordedSipEntry;

use super::sides::Sides;

/// The verdict site a request from the other side's address is charged to.
pub const SITE: &str = "per-side source";

/// Fails `verdict` once per side that took a request the system sent from
/// another address than that side's: each request of `entries` (the wire's
/// recording) that reached one of `addrs` (endpoint id → its bound socket)
/// from none of them and whose bytes are among `recorded`, the arrivals the
/// run recorded ([`arrivals`]). Between each pair of `opened_by_the_system`, a
/// bound socket and where a connection to it came from, the IP is judged alone.
pub fn record(
    sides: &Sides,
    addrs: &BTreeMap<String, SocketAddr>,
    entries: &[RecordedSipEntry],
    recorded: &BTreeSet<&[u8]>,
    opened_by_the_system: &BTreeSet<(SocketAddr, SocketAddr)>,
    verdict: &mut RunVerdict,
) {
    let endpoint_at: BTreeMap<SocketAddr, &str> =
        addrs.iter().map(|(id, addr)| (*addr, id.as_str())).collect();
    let mut breaches: BTreeMap<SocketAddr, Vec<String>> = BTreeMap::new();
    let judged = entries
        .iter()
        .filter(|e| !endpoint_at.contains_key(&e.from) && recorded.contains(&e.raw[..]));
    for entry in judged {
        let Some(method) = sip_message::sniff::req_method(&entry.raw) else { continue };
        let Some(endpoint) = endpoint_at.get(&entry.to) else { continue };
        let expected = sides.side_of(endpoint);
        let is_its_side = entry.from == expected
            || (entry.from.ip() == expected.ip()
                && opened_by_the_system.contains(&(entry.to, entry.from)));
        if !is_its_side {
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

/// Every arrival the run recorded: the bytes of each message its `ladders`
/// record as arriving, under whatever key (a leg, a background policy's
/// actor, `unattributed`).
pub fn arrivals(ladders: &BTreeMap<String, Vec<RecordedMessage>>) -> BTreeSet<&[u8]> {
    ladders
        .values()
        .flatten()
        .filter(|message| message.dir == Dir::In)
        .map(RecordedMessage::wire)
        .collect()
}

#[cfg(test)]
#[path = "sources_tests.rs"]
mod tests;
