//! What a cell is told of the connections of its parties, whatever its verdict: how each
//! stood as the cell began, and each outage it had an instant of.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::Path;

use sip_mux::connections::{Happened, Loss, Stood};

use super::parties::{written, Parties, CONNECTIONS_FILE};

/// A cell that runs, and how its parties stood as it began.
pub struct Watched<'a> {
    parties: &'a Parties,
    /// Where its endpoints are bound.
    bound: BTreeSet<SocketAddr>,
    since: i64,
    stood: Vec<Stood>,
    /// How many events the batch had left out.
    left_out: u64,
}

impl<'a> Watched<'a> {
    pub fn from(since: i64, parties: &'a Parties, bound: BTreeSet<SocketAddr>) -> Self {
        let stood = parties.fabric().stood(&bound);
        Self { stood, left_out: parties.left_out(), parties, bound, since }
    }

    /// The cell ended at `until`. Writes in `bundle`, one a line and nothing where there is
    /// none: each of its parties that did not listen or was not connected as it began, its
    /// outages, the events of its parties' connections, and how many more the batch left
    /// out. Returns what its summary says of each outage.
    pub fn ended(&self, bundle: &Path, until: i64) -> Vec<String> {
        let log = self.parties.fabric().log();
        let outages = log.outages(&self.bound, self.since, until);
        let said: Vec<_> = outages.iter().map(|outage| self.said(outage)).collect();
        let told = outages.iter().zip(&said).map(|(outage, said)| {
            let Loss { party, to, at_ms, ended, again_after_ms } = outage;
            let again = again_after_ms.map(|after| at_ms.saturating_add(after));
            serde_json::json!({
                "outage": said, "party": party, "to": to,
                "fromMs": at_ms, "toMs": again, "ended": ended
            })
        });
        let stood = self.stood.iter().map(|party| serde_json::json!(party));
        let met = log.met(&self.bound, self.since);
        let met = met.iter().map(|event| serde_json::json!(event));
        let more = self.parties.left_out().saturating_sub(self.left_out);
        let more = (more > 0).then(|| serde_json::json!({ "leftOut": more }));
        let lines: String =
            stood.chain(told).chain(met).chain(more).map(|line| format!("{line}\n")).collect();
        if !lines.is_empty() {
            if let Err(unwritten) = written(&bundle.join(CONNECTIONS_FILE), &lines) {
                crate::diag::line(unwritten);
            }
        }
        said
    }

    /// `outage` in a sentence, its times counted from the start of the cell.
    fn said(&self, outage: &Loss) -> String {
        let Loss { party, to, at_ms, ended, again_after_ms } = outage;
        let from = at_ms.saturating_sub(self.since);
        let until = again_after_ms.map(|after| format!("to {} ms", from.saturating_add(after)));
        let until = until.unwrap_or_else(|| "on".to_string());
        let whom = match ended {
            Happened::Closed => "closed by the other end",
            Happened::Broken => "broken",
            _ => "let go by the party",
        };
        format!(
            "{party} had no connection to {to} from {from} ms {until}, {whom}: a failure may come from it"
        )
    }
}

#[cfg(test)]
#[path = "outages_tests.rs"]
mod tests;
