//! The per-side source check of a two-sided system (`super::sides`) as a
//! verdict failure: each request the system sent a scripted endpoint came
//! from the address the system takes SIP at on that endpoint's side, so a
//! system serving one address for both sides fails the cell. Read off the
//! binder's recording, where an arrival from outside the recorded binds
//! carries the datagram's source address and the endpoint socket it reached.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use pivot_schema::bundle::{Failure, RunVerdict};
use sip_net_testkit::RecordedSipEntry;

use super::sides::Sides;

/// The verdict site a request from the other side's address is charged to.
pub const SITE: &str = "per-side source";

/// Fails `verdict` once per side that took a request the system sent from
/// another address than that side's: each request of `entries` (the
/// binder's recording) that reached one of `addrs` (endpoint id → its bound
/// socket) from outside the recorded binds.
pub fn record(
    sides: &Sides,
    addrs: &BTreeMap<String, SocketAddr>,
    entries: &[RecordedSipEntry],
    verdict: &mut RunVerdict,
) {
    let endpoint_at: BTreeMap<SocketAddr, &str> =
        addrs.iter().map(|(id, addr)| (*addr, id.as_str())).collect();
    let mut breaches: BTreeMap<SocketAddr, Vec<String>> = BTreeMap::new();
    for entry in entries.iter().filter(|e| e.from_lane.is_none()) {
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

#[cfg(test)]
#[path = "sources_tests.rs"]
mod tests;
