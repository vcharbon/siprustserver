//! What each front proxy's registry read of the workers' addresses, over the
//! run: the spans in which it did not hold an address as its worker's, `Alive`
//! or `Slow`; for a proxy that reaches its workers on links, also those in which
//! it had no link to it. In one, the proxy sends a response whose Via names that
//! address to the call's other owner, or to that owner's other address
//! (ADR-0055 §8).
//!
//! The registries are read at every belief the views ledger records, around
//! every change a scenario drives through a [`ProxySut`](crate::ProxySut) and
//! at each 100 ms sample. A span starts at the last reading that still held the
//! address and ends at the first that holds it again, so where a health probe
//! turned the registry it is wider than the truth by a sample at most.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;

use sip_proxy::registry::simulated::SimulatedWorkerRegistry;
use sip_proxy::registry::WorkerRegistry;
use sip_proxy::ProxyAddr;

/// Whether a proxy has a link to the worker at an address now.
pub type HasLink = Arc<dyn Fn(SocketAddr) -> bool + Send + Sync>;

/// Every SIP address each worker ordinal held during the run.
pub type WorkerAddrs = HashMap<String, HashSet<SocketAddr>>;

/// Capture instants, by recording `seq`: after `after`, up to `until`; `None`
/// is the end of the run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Span {
    after: u64,
    until: Option<u64>,
}

/// One front proxy's readings.
#[derive(Clone, Debug, Default)]
pub struct ProxyReads {
    /// The lanes the proxy sends and takes on.
    lanes: HashSet<String>,
    /// The spans each worker address was not held in; an address read at least
    /// once has an entry.
    unheld: HashMap<SocketAddr, Vec<Span>>,
}

impl ProxyReads {
    /// A proxy on `lanes` that has read no address yet.
    pub fn on(lanes: impl IntoIterator<Item = String>) -> Self {
        Self { lanes: lanes.into_iter().collect(), unheld: HashMap::new() }
    }

    /// Whether `lane` is one of the proxy's.
    pub fn has_lane(&self, lane: &str) -> bool {
        self.lanes.contains(lane)
    }

    /// Take the reading of `at` made at capture instant `now`, the previous
    /// reading having been made at `before`. An address first read unheld was
    /// never held before.
    pub fn read(&mut self, at: SocketAddr, held: bool, before: u64, now: u64) {
        let first = !self.unheld.contains_key(&at);
        let spans = self.unheld.entry(at).or_default();
        let open = spans.last_mut().filter(|s| s.until.is_none());
        match (open, held) {
            (Some(span), true) => span.until = Some(now),
            (None, false) => {
                spans.push(Span { after: if first { 0 } else { before }, until: None })
            }
            _ => {}
        }
    }

    /// Whether the proxy did not hold `at` when the message `seq` was captured.
    pub fn unheld_at(&self, at: &SocketAddr, seq: u64) -> bool {
        self.unheld.get(at).is_some_and(|spans| {
            spans.iter().any(|s| seq > s.after && s.until.is_none_or(|until| seq <= until))
        })
    }
}

/// A front proxy, and what says which workers it holds.
struct Watched {
    reads: ProxyReads,
    registry: SimulatedWorkerRegistry,
    /// Where it reaches them on links; `None` over datagrams.
    links: Option<HasLink>,
}

/// The run's front proxies, with what each read so far.
#[derive(Default)]
pub(crate) struct WatchedProxies {
    proxies: Vec<Watched>,
    /// The capture instant of the last reading.
    read_at: u64,
}

impl WatchedProxies {
    /// Read `registry`, the one of the proxy on `lanes`, and its `links` from now on.
    pub(crate) fn watch(
        &mut self,
        lanes: impl IntoIterator<Item = String>,
        registry: SimulatedWorkerRegistry,
        links: Option<HasLink>,
    ) {
        self.proxies.push(Watched { reads: ProxyReads::on(lanes), registry, links });
    }

    /// Read every address of `workers` in every registry, at capture instant
    /// `now`.
    pub(crate) fn read(&mut self, workers: &WorkerAddrs, now: u64) {
        let before = std::mem::replace(&mut self.read_at, now);
        for Watched { reads, registry, links } in &mut self.proxies {
            for (ordinal, addrs) in workers {
                for at in addrs {
                    let bound = ProxyAddr::new(at.ip().to_string(), at.port());
                    let held = registry
                        .lookup_by_address(&bound)
                        .is_some_and(|w| w.id == *ordinal && w.serves_dialogs())
                        && links.as_ref().is_none_or(|has_link| has_link(*at));
                    reads.read(*at, held, before, now);
                }
            }
        }
    }

    /// What each proxy read so far.
    pub(crate) fn reads(&self) -> Vec<ProxyReads> {
        self.proxies.iter().map(|watched| watched.reads.clone()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at() -> SocketAddr {
        "127.0.0.1:5091".parse().unwrap()
    }

    fn unheld(reads: &ProxyReads) -> Vec<u64> {
        (1..=9).filter(|seq| reads.unheld_at(&at(), *seq)).collect()
    }

    #[test]
    fn a_span_runs_from_the_last_reading_that_held_the_address_to_the_next_one() {
        let mut reads = ProxyReads::default();
        reads.read(at(), true, 0, 1);
        reads.read(at(), true, 1, 3);
        assert_eq!(unheld(&reads), Vec::<u64>::new());
        reads.read(at(), false, 3, 5);
        assert_eq!(unheld(&reads), [4, 5, 6, 7, 8, 9]);
        reads.read(at(), false, 5, 6);
        reads.read(at(), true, 6, 7);
        assert_eq!(unheld(&reads), [4, 5, 6, 7]);
    }

    #[test]
    fn an_address_first_read_unheld_was_never_held_before() {
        let mut reads = ProxyReads::default();
        assert_eq!(unheld(&reads), Vec::<u64>::new(), "an address nobody read");
        reads.read(at(), false, 4, 5);
        reads.read(at(), true, 5, 6);
        assert_eq!(unheld(&reads), [1, 2, 3, 4, 5, 6]);
    }
}
