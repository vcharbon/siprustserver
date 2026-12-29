//! The registry of a core whose messages reach the workers on links (ADR-0090).
//!
//! A worker that stops on purpose serves its calls until its own exit (ADR-0031 D5). A
//! datagram sent to its backup is relayed to it meanwhile; what came on a connection is
//! not (ADR-0047 D1), so here its dialogs stay with it for as long as its link is open.
//! Nothing else differs: it is given no new call.

use std::net::SocketAddr;
use std::sync::Arc;

use tokio::sync::{broadcast, watch};

use super::{WorkerEntry, WorkerHealth, WorkerId, WorkerRegistry};
use crate::addr::ProxyAddr;
use crate::strategies::IsLinked;

pub(crate) struct LinkedRegistry {
    pub inner: Arc<dyn WorkerRegistry>,
    pub is_linked: IsLinked,
}

impl LinkedRegistry {
    /// The leaving worker `sought` holds for, its link open: that is what says it is alive.
    fn leaving_linked(&self, sought: impl Fn(&WorkerEntry) -> bool) -> Option<WorkerEntry> {
        let worker = self.inner.leaving().into_iter().find(|worker| sought(worker))?;
        (self.is_linked)(&worker.address)
            .then_some(WorkerEntry { health: WorkerHealth::Alive, ..worker })
    }
}

impl WorkerRegistry for LinkedRegistry {
    fn resolve(&self, id: &str) -> Option<WorkerEntry> {
        self.inner.resolve(id).or_else(|| self.leaving_linked(|worker| worker.id == id))
    }

    fn lookup_by_address(&self, addr: &ProxyAddr) -> Option<WorkerEntry> {
        self.leaving_linked(|worker| worker.address == *addr)
            .or_else(|| self.inner.lookup_by_address(addr))
    }

    fn snapshot(&self) -> Vec<WorkerEntry> {
        self.inner.snapshot()
    }

    fn probed(&self) -> Vec<WorkerEntry> {
        self.inner.probed()
    }

    fn leaving(&self) -> Vec<WorkerEntry> {
        self.inner.leaving()
    }

    fn places(&self) -> watch::Receiver<Arc<[SocketAddr]>> {
        self.inner.places()
    }

    fn routes_on_answers(&self) -> bool {
        self.inner.routes_on_answers()
    }

    fn away_ordinals(&self) -> Vec<WorkerId> {
        self.inner.away_ordinals()
    }

    fn rearm_departed(&self, addr: &ProxyAddr) {
        self.inner.rearm_departed(addr);
    }

    fn synced(&self) -> bool {
        self.inner.synced()
    }

    fn read_dead(&self) -> broadcast::Receiver<WorkerId> {
        self.inner.read_dead()
    }

    fn read_dead_now(&self) -> Vec<WorkerId> {
        self.inner.read_dead_now()
    }

    fn read_recovered(&self) -> broadcast::Receiver<WorkerId> {
        self.inner.read_recovered()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};

    use sip_clock::Clock;

    use super::*;
    use crate::registry::simulated::SimulatedWorkerRegistry;

    /// A worker that stops keeps its dialogs, by its ordinal and its address, for as long as
    /// its link is open and it is in the slice; a core with no links reads it gone at once.
    #[test]
    fn a_leaving_worker_keeps_its_dialogs_while_its_link_is_open() {
        let at = |port| ProxyAddr::new("192.0.2.1", port);
        let workers = [("w0", 5070), ("w1", 5071)].map(|(id, p)| WorkerEntry::alive(id, at(p)));
        let pool = SimulatedWorkerRegistry::with_clock(workers.to_vec(), Clock::test_at(0));
        let is_open = Arc::new(AtomicBool::new(true));
        let open = is_open.clone();
        let linked = LinkedRegistry {
            inner: Arc::new(pool.clone()),
            is_linked: Arc::new(move |_| open.load(SeqCst)),
        };
        let reads = |registry: &dyn WorkerRegistry| {
            let by_id = registry.resolve("w0").map(|w| (w.address, w.health));
            (by_id, registry.lookup_by_address(&at(5070)).map(|w| w.health))
        };
        let (alive, gone) = (WorkerHealth::Alive, (None, Some(WorkerHealth::Dead)));
        let kept = (Some((at(5070), alive)), Some(alive));

        pool.set_conditions("w0", false, true);
        assert_eq!((reads(&linked), reads(&pool)), (kept.clone(), gone.clone()));
        pool.set_health("w1", WorkerHealth::Slow);
        assert_eq!(reads(&linked), kept, "after another recompose");
        assert!(linked.snapshot().iter().all(|worker| worker.id != "w0"), "no new call");
        assert_eq!(linked.places().borrow().len(), 2, "its link stays");

        is_open.store(false, SeqCst);
        assert_eq!(reads(&linked), gone);
        is_open.store(true, SeqCst);
        pool.remove("w0");
        assert_eq!(reads(&linked), gone, "out of the slice");
        assert_eq!(linked.places().borrow().len(), 1);
    }
}
