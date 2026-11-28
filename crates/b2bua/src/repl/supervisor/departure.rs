//! A peer that left the membership set while its flows ran: its departure is
//! confirmed on this node's own Backup flow from it before the peer is parked
//! and the router told (ADR-0047 D1). A process that outlives its endpoint's
//! removal still holds its calls, and its stream says so.

use std::sync::atomic::Ordering;

use tokio::time::Instant;

use super::peer_entry::{Departure, PeerEntry};
use super::{wiring, ReplicationSupervisor};

impl ReplicationSupervisor {
    /// Begins the confirmation of `ord`'s departure, unless one is in wait.
    /// Called with the `peers` lock held: it spawns and never awaits.
    pub(super) fn confirm_departure(&self, ord: &str, entry: &mut PeerEntry) {
        if entry.leaving.is_some() {
            return;
        }
        let departure = Departure(self.inner.departures.fetch_add(1, Ordering::SeqCst) + 1);
        entry.leaving = Some(departure);
        tracing::info!(
            node = observe::node(),
            peer = %ord,
            "replication peer left the membership set: its departure waits for its stream's end"
        );
        let (this, ord) = (self.clone(), ord.to_string());
        observe::spawn_keeping_node(async move {
            while this.leaving(&ord, departure) {
                if this.confirms_dead(&ord, Instant::now()).await {
                    this.departed(&ord, departure);
                    return;
                }
            }
        });
    }

    /// Whether `departure` of `ord` still waits: neither called off by the
    /// peer's return nor ended by a stop.
    fn leaving(&self, ord: &str, departure: Departure) -> bool {
        !self.inner.stopped.load(Ordering::SeqCst)
            && self.inner.peers().get(ord).is_some_and(|e| e.leaving == Some(departure))
    }

    /// The confirmed `departure` of `ord`: both flows park and the router is
    /// told once, so it takes over the peer's calls with an INVITE in flight
    /// (ADR-0047); a quiescent call stays reactive (ADR-0014 §1). A departure
    /// called off or ended meanwhile does nothing.
    fn departed(&self, ord: &str, departure: Departure) {
        let mut peers = self.inner.peers();
        if self.inner.stopped.load(Ordering::SeqCst) {
            return;
        }
        let Some(entry) = peers.get_mut(ord).filter(|e| e.leaving == Some(departure)) else {
            return;
        };
        tracing::info!(
            node = observe::node(),
            peer = %ord,
            "replication peer parked (left the membership set, its stream ended)"
        );
        if let Some(sink) = wiring(&self.inner.repl_tx).as_ref() {
            sink.send(crate::router::ReplCommand::PeerDeparted(ord.to_string()));
        }
        entry.park();
        self.inner.departed.set(peers.values().filter(|e| e.parked()).count());
    }
}
