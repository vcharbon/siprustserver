//! [`RoundTrips`]: the replication round trip a primary's held outbox entries
//! wait, one histogram per backup peer (ADR-0055 §3).

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::Duration;

use metric_catalogue::HistogramValue;

use super::catalogue::capacity::{REPL_ROUND_TRIP, REPL_ROUND_TRIP_BUCKETS};
use super::durations::Durations;
use crate::poison::{locked, REPL_ROUND_TRIPS};

type PeerDurations = Durations<{ REPL_ROUND_TRIP_BUCKETS.len() }>;

/// One histogram per peer observed, written in the peers' order.
#[derive(Debug, Default)]
pub(super) struct RoundTrips {
    peers: Mutex<BTreeMap<String, PeerDurations>>,
}

impl RoundTrips {
    /// Count one wait of `waited` for `peer`.
    pub(super) fn observe(&self, peer: &str, waited: Duration) {
        let mut peers = locked(&self.peers, REPL_ROUND_TRIPS);
        if let Some(cells) = peers.get(peer) {
            cells.observe(&REPL_ROUND_TRIP_BUCKETS, waited);
            return;
        }
        let cells = PeerDurations::default();
        cells.observe(&REPL_ROUND_TRIP_BUCKETS, waited);
        peers.insert(peer.to_string(), cells);
    }

    /// The waits observed for `peer`; `None` before its first.
    pub(super) fn of(&self, peer: &str) -> Option<HistogramValue> {
        let peers = locked(&self.peers, REPL_ROUND_TRIPS);
        peers.get(peer).map(|cells| cells.value(&REPL_ROUND_TRIP_BUCKETS))
    }

    /// Write the family, one series per peer observed.
    pub(super) fn render(&self, s: &mut String) {
        let rows: Vec<([String; 1], HistogramValue)> = {
            let peers = locked(&self.peers, REPL_ROUND_TRIPS);
            let value = |cells: &PeerDurations| cells.value(&REPL_ROUND_TRIP_BUCKETS);
            peers.iter().map(|(peer, cells)| ([peer.clone()], value(cells))).collect()
        };
        REPL_ROUND_TRIP.render_histogram_rows(s, rows);
    }
}
