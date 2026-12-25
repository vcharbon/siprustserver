//! What a node counts of each peer: its connections, the dials to it, the messages
//! both ways.
//!
//! One [`Traffic`] serves every endpoint of a node and its transaction layer, and is
//! the one place a peer becomes a label. A label comes from the name a peer proved or
//! a destination is configured under, once an endpoint has a connection to it open or
//! being opened: never from an address, from what a refused connection showed, nor
//! from a name a route alone states. It holds a stated number of labels: the peers
//! past it, and those never met, are counted together under [`OVERFLOW`], so no peer
//! decides how many series there are. One authority that may vouch for many names can
//! take them all: [`Traffic::grouped_by`] gives its peers one label.

use std::collections::BTreeMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, RwLock};

use metric_catalogue::OVERFLOW;
use sip_message::Transport;

use crate::poison;
use crate::stream::{CloseReason, PeerName};

mod families;
mod row;

pub use families::FAMILIES;
pub use row::{DialResult, Direction, MessageKind, OpenedBy, Row};

/// The label of what no authenticated peer is behind: every datagram, and the
/// connections of a listener that secures none.
pub const NOBODY: &str = "_none";

/// The peers a node counts apart unless told otherwise.
const PEERS_APART: usize = 1_024;

/// Names the group a peer is counted in, or gives the peer's own name back.
pub type Grouping = Arc<dyn Fn(&PeerName) -> PeerName + Send + Sync>;

/// The counts of a node, by peer.
pub struct Traffic {
    peers_apart: usize,
    grouping: Option<Grouping>,
    nobody: Arc<Row>,
    past_the_bound: Arc<Row>,
    apart: RwLock<BTreeMap<PeerName, Arc<Row>>>,
}

impl Default for Traffic {
    fn default() -> Self {
        Self::of_at_most(PEERS_APART)
    }
}

impl std::fmt::Debug for Traffic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Traffic").field("peers_apart", &self.peers_apart).finish_non_exhaustive()
    }
}

impl Traffic {
    /// Counts `peers_apart` labels apart at most, the first met.
    pub fn of_at_most(peers_apart: usize) -> Self {
        Self {
            peers_apart,
            grouping: None,
            nobody: Arc::default(),
            past_the_bound: Arc::default(),
            apart: RwLock::default(),
        }
    }

    /// Counts each peer under the label `grouping` gives it, so that many small ones
    /// share one. It is asked for every message: it must be quick and must not block.
    pub fn grouped_by(self, grouping: Grouping) -> Self {
        Self { grouping: Some(grouping), ..self }
    }

    /// The counts of `peer`, which an endpoint has a connection to, open or being
    /// opened: counted apart from here on, as far as the bound goes.
    pub(crate) fn met(&self, peer: Option<&PeerName>) -> Arc<Row> {
        let Some(peer) = peer else { return self.nobody.clone() };
        let row = self.label_of(peer).and_then(|label| self.apart(label));
        row.unwrap_or_else(|| self.past_the_bound.clone())
    }

    /// The counts of `peer`, those past the bound's for one no endpoint met; `None` for
    /// what no authenticated peer is behind.
    pub fn of(&self, peer: Option<&PeerName>) -> Arc<Row> {
        let Some(peer) = peer else { return self.nobody.clone() };
        let row = self.label_of(peer).and_then(|label| self.known(&label));
        row.unwrap_or_else(|| self.past_the_bound.clone())
    }

    /// What `peer` is counted under, for a family counted elsewhere: of all it is
    /// given, no more differ than are counted apart.
    pub fn label(&self, peer: &PeerName) -> String {
        let label = self.label_of(peer).filter(|label| self.known(label).is_some());
        label.map_or_else(|| OVERFLOW.to_string(), |label| label.to_string())
    }

    /// The label of `peer`; `None` where its grouping fails, or gives one kept for
    /// something else.
    fn label_of(&self, peer: &PeerName) -> Option<PeerName> {
        let label = match &self.grouping {
            None => peer.clone(),
            Some(grouping) => catch_unwind(AssertUnwindSafe(|| grouping(peer))).ok()?,
        };
        (label.as_str() != NOBODY && label.as_str() != OVERFLOW).then_some(label)
    }

    fn known(&self, label: &PeerName) -> Option<Arc<Row>> {
        poison::read_traffic(&self.apart).get(label).cloned()
    }

    /// The counts of `label`; `None` for one met past the bound.
    fn apart(&self, label: PeerName) -> Option<Arc<Row>> {
        if let Some(row) = self.known(&label) {
            return Some(row);
        }
        let mut apart = poison::write_traffic(&self.apart);
        if apart.len() >= self.peers_apart && !apart.contains_key(&label) {
            return None;
        }
        Some(apart.entry(label).or_default().clone())
    }

    /// Every label with its counts.
    fn rows(&self) -> Vec<(String, Arc<Row>)> {
        let apart = poison::read_traffic(&self.apart);
        let named = apart.iter().map(|(label, row)| (label.to_string(), row.clone()));
        let kept = [(NOBODY, &self.nobody), (OVERFLOW, &self.past_the_bound)];
        kept.map(|(label, row)| (label.to_string(), row.clone())).into_iter().chain(named).collect()
    }
}

/// A connection counted open until it is dropped.
pub(crate) struct Counted {
    row: Arc<Row>,
    carried: (Transport, OpenedBy),
    /// Why it ended, once that is known.
    pub ended: CloseReason,
}

impl Counted {
    pub fn open(row: Arc<Row>, carried: (Transport, OpenedBy)) -> Self {
        row.opened(carried);
        Self { row, carried, ended: CloseReason::Fault }
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        self.row.closed(self.carried, self.ended);
    }
}

#[cfg(test)]
mod tests;
