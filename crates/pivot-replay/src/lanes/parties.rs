//! The parties of a lane whose SIP goes over TCP or TLS. The batch keeps one connection of
//! each to each address of the system it states, from before the first cell to its end, and
//! every cell of the party is on it: were each cell to have its own, the system could send
//! a cell's call on another's.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use sip_clock::Clock;
pub use sip_mux::connections::PartySpec;
use sip_mux::connections::{ConnectionEvent, ConnectionLog, Happened, OverConnections};
use sip_net::SignalingNetwork;

use crate::Failure;

/// Each event of the parties' connections, one JSON object a line: the batch's in its work
/// directory, and in the bundle of a cell those its own parties met while it ran.
pub const CONNECTIONS_FILE: &str = "connections.jsonl";

/// The parties of a batch on connections, each connection's story kept.
#[derive(Clone)]
pub struct Parties {
    log: Arc<ConnectionLog>,
}

impl Parties {
    /// `parties` on connections of `fabric`, every other address on it as it is.
    pub fn over(
        fabric: Arc<dyn SignalingNetwork>,
        parties: &[PartySpec],
        clock: &Clock,
    ) -> Result<(Self, OverConnections), Failure> {
        let connected = |party: &PartySpec| {
            let refused = |why| Failure::Refused(format!("party at {}: {why}", party.address));
            party.connected(clock).map_err(refused)
        };
        let connected = parties.iter().map(connected).collect::<Result<_, _>>()?;
        let over = OverConnections::new(fabric, connected, clock.clone());
        let over = over.map_err(|why| Failure::Refused(format!("parties: {why}")))?;
        Ok((Self { log: over.log() }, over))
    }

    /// The party and the address the system came from, of each connection the system
    /// opened to a party.
    pub fn opened_by_the_system(&self) -> BTreeSet<(SocketAddr, SocketAddr)> {
        let (events, _) = self.log.events();
        let is_its = |event: &&ConnectionEvent| !event.is_own && event.happened == Happened::Opened;
        events.iter().filter(is_its).map(|event| (event.party, event.to)).collect()
    }

    /// Writes in `bundle` the events from `since` on of the connections of those parties
    /// that are bound at one of `addresses`, if there are any.
    pub fn write_met(
        &self,
        bundle: &Path,
        addresses: &BTreeSet<SocketAddr>,
        since: i64,
    ) -> Result<(), Failure> {
        let (events, _) = self.log.events();
        let met =
            |event: &&ConnectionEvent| event.at_ms >= since && addresses.contains(&event.party);
        let lines: String = events
            .iter()
            .filter(met)
            .map(|event| serde_json::to_string(event).unwrap_or_default() + "\n")
            .collect();
        if lines.is_empty() {
            return Ok(());
        }
        written(&bundle.join(CONNECTIONS_FILE), &lines)
    }

    /// Writes every event so far in `work_dir`, and tells what the batch's end states: how
    /// many connections the parties opened, each one of those lost, and how many the system
    /// asked of a party that does not listen.
    pub fn told(&self, work_dir: &Path) -> Result<serde_json::Value, Failure> {
        written(&work_dir.join(CONNECTIONS_FILE), &self.log.lines())?;
        Ok(serde_json::json!({
            "opened": self.log.opened_so_far(),
            "lost": self.log.losses(),
            "refused": self.log.refused(),
        }))
    }
}

fn written(path: &Path, lines: &str) -> Result<(), Failure> {
    let dir = path.parent().unwrap_or(path);
    std::fs::create_dir_all(dir)
        .and_then(|()| std::fs::write(path, lines))
        .map_err(|e| Failure::Environment(format!("write {}: {e}", path.display())))
}

#[cfg(test)]
#[path = "parties_tests.rs"]
mod tests;
