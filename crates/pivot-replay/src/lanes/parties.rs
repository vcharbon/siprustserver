//! The parties of a lane whose SIP goes over TCP or TLS. The batch keeps one connection of
//! each to each address of the system it states, from before the first cell to its end, and
//! every cell of the party is on it: were each cell to have its own, the system could send
//! a cell's call on another's.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::Deserialize;
use sip_clock::Clock;
use sip_mux::connections::{
    ByAddress, ConnectedParty, ConnectionEvent, ConnectionLog, Happened, OverConnections,
    TlsParties,
};
use sip_net::stream::Securing;
use sip_net::SignalingNetwork;

use crate::Failure;

/// Each event of the parties' connections, one JSON object a line: the batch's in its work
/// directory, and in the bundle of a cell those its own parties met while it ran.
pub const CONNECTIONS_FILE: &str = "connections.jsonl";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Over {
    Tcp,
    Tls,
}

/// One entry of the batch-spec's `parties`. A party of the lane none names is on UDP.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartySpec {
    /// Where the party is bound, `ip:port`: the address the run-specs bind its endpoints at.
    pub address: SocketAddr,
    pub transport: Over,
    /// Whether the system may connect to the party. An attempt to connect to one that does
    /// not listen is closed unread, and counted.
    #[serde(default = "listens")]
    pub listens: bool,
    /// Where the party connects to the system: `ip:port` over TCP; over TLS `name@ip:port`,
    /// the name the system's certificate there is for.
    pub outsides: Vec<String>,
    /// Over TLS, the directory holding `ca.pem`, `<name>.pem` and `<name>.key`.
    #[serde(default)]
    pub certificates: Option<PathBuf>,
    /// Over TLS, the name the party's own certificate is for.
    #[serde(default)]
    pub name: Option<String>,
}

fn listens() -> bool {
    true
}

impl PartySpec {
    fn connected(&self, clock: &Clock) -> Result<ConnectedParty, String> {
        if self.address.port() == 0 || self.address.ip().is_unspecified() {
            return Err("it is bound at an address and a port of its own".to_string());
        }
        if self.outsides.is_empty() {
            return Err("outsides: it connects to no address of the system".to_string());
        }
        let securing = match self.transport {
            Over::Tcp => self.plain()?,
            Over::Tls => self.over_tls(clock)?,
        };
        Ok(ConnectedParty { at: self.address, securing, listens: self.listens })
    }

    fn plain(&self) -> Result<Arc<dyn Securing>, String> {
        if self.certificates.is_some() || self.name.is_some() {
            return Err("certificates and a name are of a party on TLS".to_string());
        }
        let address = |stated: &String| {
            stated.parse::<SocketAddr>().map_err(|e| format!("outsides {stated:?}: {e}"))
        };
        let outsides = self.outsides.iter().map(address).collect::<Result<Vec<_>, _>>()?;
        Ok(Arc::new(ByAddress::new(&outsides)?))
    }

    fn over_tls(&self, clock: &Clock) -> Result<Arc<dyn Securing>, String> {
        let (Some(dir), Some(name)) = (&self.certificates, &self.name) else {
            return Err("over TLS it states its certificates and its name".to_string());
        };
        let outsides = self.outsides.iter().map(|stated| stated.parse()).collect::<Result<_, _>>();
        let own = [(name.as_str(), self.address)];
        TlsParties::read(dir, &own, outsides?, clock.clone())?.securing(self.address)
    }
}

/// The parties of a batch on connections, each connection's story kept.
#[derive(Clone)]
pub struct Parties {
    at: BTreeSet<SocketAddr>,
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
        let at = parties.iter().map(|party| party.address).collect();
        Ok((Self { at, log: over.log() }, over))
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
        let met = |event: &&ConnectionEvent| {
            event.at_ms >= since
                && self.at.contains(&event.party)
                && addresses.contains(&event.party)
        };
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
