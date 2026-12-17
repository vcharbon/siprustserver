//! [`PeerLink`] — this node's link state toward one peer, as the supervisor
//! holds it: read-only introspection.

use super::ReplicationSupervisor;

/// This node's link state toward one peer, as the supervisor holds it —
/// read-only introspection ([`peer_link`](ReplicationSupervisor::peer_link)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerLink {
    /// The ordinal was never in this node's membership view.
    Absent,
    /// The peer left the membership set and its departure is confirmed: both
    /// flows are interrupted, the retained watermarks survive for a warm resume.
    Parked,
    /// The peer left the membership set and this node's Backup flow from it has
    /// not confirmed its departure yet: both flows still run.
    Leaving,
    /// The Reclaim flow's puller is running toward a ready peer.
    Active,
    /// The Reclaim flow's puller is running toward a member that is present in
    /// the snapshot but not `ready` — pulled on presence alone (ADR-0031 D1).
    Kept,
}

impl ReplicationSupervisor {
    /// How many peers read [`PeerLink::Parked`], as of the last reconcile,
    /// readable without the `peers` lock.
    pub fn departed_count(&self) -> crate::repl::DepartedCount {
        self.inner.departed.clone()
    }

    /// This node's link state toward `peer` ([`PeerLink`]): `Active` while its
    /// Reclaim puller runs toward a ready member, `Kept` while it runs toward a
    /// member that is present but not ready, `Leaving` once it left the
    /// membership set until its stream confirms it, `Parked` then (the entry and
    /// its watermarks are retained), `Absent` when
    /// the ordinal was never seen. Pure read — it folds no puller status and
    /// spawns nothing.
    pub fn peer_link(&self, peer: &str) -> PeerLink {
        match self.inner.peers().get(peer) {
            None => PeerLink::Absent,
            Some(e) if e.leaving.is_some() => PeerLink::Leaving,
            Some(e) if e.reclaim.status_rx.is_some() && e.ready => PeerLink::Active,
            Some(e) if e.reclaim.status_rx.is_some() => PeerLink::Kept,
            Some(_) => PeerLink::Parked,
        }
    }
}
