//! What a worker's replication streams show of a peer: its link, what its
//! Backup flow heard, and the router age the peer's `Noop`s state.

use std::time::Duration;

use repl_net::frame::{Partition, Watermark};
use tokio::time::Instant;

use super::ReplicatedB2buaSut;

impl ReplicatedB2buaSut {
    /// This node's replication link toward `peer` as its supervisor holds it
    /// (`Absent` while crashed or unreplicated).
    pub fn peer_link(&self, peer: &str) -> b2bua::repl::PeerLink {
        self.core
            .as_ref()
            .and_then(|c| c.supervisor())
            .map(|s| s.peer_link(peer))
            .unwrap_or(b2bua::repl::PeerLink::Absent)
    }

    /// This node's running time, as its silence judgements count it; `None`
    /// while crashed or unreplicated. A cell holds it to freeze the process.
    pub fn awake(&self) -> Option<b2bua::repl::Awake> {
        self.core.as_ref().and_then(|c| c.supervisor()).map(|s| s.awake())
    }

    /// How long ago `peer`'s router last turned, as this node's Backup flow
    /// from `peer` last heard it; `None` before the first `Noop`, while
    /// crashed or unreplicated.
    pub fn peer_router_age(&self, peer: &str) -> Option<Duration> {
        self.core.as_ref().and_then(|c| c.supervisor()).and_then(|s| s.peer_router_age(peer))
    }

    /// Whether a frame from `peer` reached this node's Backup flow after
    /// `since`.
    pub fn heard_from_since(&self, peer: &str, since: Instant) -> bool {
        self.core
            .as_ref()
            .and_then(|c| c.supervisor())
            .is_some_and(|s| s.heard_from_since(peer, since))
    }

    /// The retained watermark of the **Backup** flow this node pulls from
    /// `peer` — the stream that carries the peer's forward flushes into this
    /// node's backup partition. Continuous across a condition flip (no puller
    /// respawn); `(0,0)` while crashed or unreplicated.
    pub fn backup_flow_watermark(&self, peer: &str) -> Watermark {
        self.core
            .as_ref()
            .and_then(|c| c.supervisor())
            .map(|s| s.flow_watermark(peer, Partition::Bak))
            .unwrap_or_else(|| Watermark::new(0, 0))
    }
}
