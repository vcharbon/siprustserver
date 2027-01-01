//! The parties of a lane whose SIP goes over TCP or TLS. The batch keeps one connection of
//! each to each address of the system it states, from before the first cell to its end, and
//! every cell of the party is on it: were each cell to have its own, the system could send
//! a cell's call on another's.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use pivot_interpreter::HangUp;
use scenario_harness::egress::Way;
use sip_clock::Clock;
pub use sip_mux::connections::PartySpec;
use sip_mux::connections::{ConnectionLog, Happened, OverConnections};
use sip_mux::MuxCore;
use sip_net::SignalingNetwork;
use sip_net_testkit::RecordedSipEntry;

use crate::Failure;

/// Each event of the parties' connections, one JSON object a line: the batch's in its work
/// directory, and in the bundle of a cell those its own parties met while it ran.
pub const CONNECTIONS_FILE: &str = "connections.jsonl";

/// The parties of a batch on connections, each connection's story kept.
pub struct Parties {
    over: OverConnections,
    log: Arc<ConnectionLog>,
    ways: BTreeMap<SocketAddr, Way>,
    /// How the parties stood as the first cell of this run began; `None` before it.
    began: tokio::sync::Mutex<Option<Result<(), String>>>,
}

impl Parties {
    /// `parties` on connections of `fabric`, every other address on it as it is.
    pub fn over(
        fabric: Arc<dyn SignalingNetwork>,
        parties: &[PartySpec],
        clock: &Clock,
    ) -> Result<Self, Failure> {
        let connected = |party: &PartySpec| {
            let refused = |why| Failure::Refused(format!("party at {}: {why}", party.address));
            party.connected(clock).map_err(refused)
        };
        let connected = parties.iter().map(connected).collect::<Result<_, _>>()?;
        let over = OverConnections::new(fabric, connected, clock.clone());
        let over = over.map_err(|why| Failure::Refused(format!("parties: {why}")))?;
        let ways = parties.iter().map(PartySpec::way).collect();
        Ok(Self { log: over.log(), over, ways, began: Default::default() })
    }

    /// The fabric their endpoints are bound on.
    pub fn fabric(&self) -> &OverConnections {
        &self.over
    }

    /// How a call pinned to `address` reaches it; `None` for one on UDP.
    pub fn way_to(&self, address: SocketAddr) -> Option<&Way> {
        self.ways.get(&address)
    }

    /// Resolves once each party, an endpoint of `core`, is connected.
    pub async fn connected(&self, core: &MuxCore) -> Result<(), Failure> {
        self.over.connected(core).await.map_err(|e| fault(e.to_string()))
    }

    /// The next cell is the first of another run.
    pub async fn run_ended(&self) {
        *self.began.lock().await = None;
    }

    /// Resolves once the run may place its calls: its first cell waits for every party to be
    /// connected, as the batch's start does, and those beside it wait for that one. Where a
    /// party did not connect in time, each of them fails as the first, until all are
    /// connected and taken up. Nobody waits for a connection lost later in the run.
    pub async fn ready(&self, hangup: &HangUp) -> Result<(), Failure> {
        tokio::select! {
            stood = self.stood() => stood.map_err(fault),
            () = hangup.told() => Err(Failure::Stopped("told to hang up before it placed a call".into())),
        }
    }

    async fn stood(&self) -> Result<(), String> {
        let mut began = self.began.lock().await;
        let stood = match began.take() {
            None => self.over.opened().await.map_err(|e| e.to_string()),
            Some(Err(_)) if self.over.not_taken_up().is_empty() => Ok(()),
            Some(stood) => stood,
        };
        *began = Some(stood.clone());
        stood
    }

    /// The party and the address the system came from, of each connection the system
    /// opened to a party.
    pub fn opened_by_the_system(&self) -> BTreeSet<(SocketAddr, SocketAddr)> {
        self.log.opened_by_others()
    }

    /// How many events the batch left out of what it keeps, so far.
    pub fn left_out(&self) -> u64 {
        self.log.left_out()
    }

    /// Writes in `bundle` the events of the connections of those parties that are bound at one
    /// of `addresses`, from `since` on and before it the end of each one down as it began, if
    /// there are any, and last how many more than `left_out` the batch left out since.
    pub fn write_met(
        &self,
        bundle: &Path,
        addresses: &BTreeSet<SocketAddr>,
        since: i64,
        left_out: u64,
    ) -> Result<(), Failure> {
        let met = self.log.met(addresses, since);
        let mut lines: String = met
            .iter()
            .map(|event| serde_json::to_string(event).unwrap_or_default() + "\n")
            .collect();
        if let more @ 1.. = self.log.left_out().saturating_sub(left_out) {
            lines += &format!("{{\"leftOut\":{more}}}\n");
        }
        if lines.is_empty() {
            return Ok(());
        }
        written(&bundle.join(CONNECTIONS_FILE), &lines)
    }

    /// The first message of `sent`, a cell's wire, that a party had no connection to send on,
    /// as the environment's failure: to whom, and how the connection it had none in place of
    /// ended. A cell that failed without it is the system's to answer for.
    pub fn had_none_for(&self, sent: &[RecordedSipEntry]) -> Option<Failure> {
        sent.iter().find_map(|message| {
            let at_ms = i64::try_from(message.sent_ms).unwrap_or(i64::MAX);
            let (party, to) = (message.from, message.to);
            let loss = self.log.had_no_connection((party, to), &message.raw, at_ms)?;
            let line = String::from_utf8_lossy(&message.raw);
            let line = line.lines().next().unwrap_or_default();
            let down_ms = at_ms.saturating_sub(loss.at_ms);
            let again = match loss.again_after_ms {
                Some(after) => format!("open again after {after} ms"),
                None => "not open again yet".to_string(),
            };
            let ended = how(loss.ended);
            Some(fault(format!(
                "{party} had no connection to {to} as it sent {line:?}: {ended} {down_ms} ms before, {again}"
            )))
        })
    }

    /// Writes every event so far in `work_dir`, and tells what the batch's end states: how
    /// many connections the parties opened, each one of those lost, and how many the system
    /// asked of a party that does not listen. Beside them, where there are any: the
    /// connections not open now, how many events the file leaves out, how many of the
    /// system's connections were not secured, for each reason, how many `core` turned away
    /// for a limit of this side, and how often it could take none for want of a descriptor.
    pub fn told(&self, work_dir: &Path, core: &MuxCore) -> Result<serde_json::Value, Failure> {
        let turned_away = core.turned_away();
        written(
            &work_dir.join(CONNECTIONS_FILE),
            &self.log.lines(turned_away, core.accept_failures()),
        )?;
        let mut told = serde_json::json!({
            "opened": self.log.opened_so_far(),
            "lost": self.log.losses(),
            "refused": self.log.refused(),
        });
        let not_open = self.over.not_open();
        if !not_open.is_empty() {
            told["notOpen"] = serde_json::json!(not_open);
        }
        let unsecured = self.log.unsecured();
        if !unsecured.is_empty() {
            told["unsecured"] = serde_json::json!(unsecured);
        }
        for (name, count) in [
            ("leftOut", self.log.left_out()),
            ("turnedAway", turned_away),
            ("acceptFailures", core.accept_failures()),
        ] {
            if count > 0 {
                told[name] = serde_json::json!(count);
            }
        }
        Ok(told)
    }
}

/// How a connection ended, in words.
fn how(ended: Happened) -> &'static str {
    match ended {
        Happened::Closed => "closed by the other end",
        Happened::Broken => "broken",
        _ => "let go by the party",
    }
}

fn fault(why: String) -> Failure {
    Failure::Environment(format!("the parties: {why}"))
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
