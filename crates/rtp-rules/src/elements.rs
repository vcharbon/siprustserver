//! The elements that do not touch RTP, as rule 11 reads them: their ports,
//! and which two of them forward to each other from which instant.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

/// The ports of the elements a check judges pass-through on, and their
/// pairs: a packet that reaches one port of a pair leaves by the other. A
/// port's pair holds from the instant it was stated until a later pair
/// names that port (a relay reuses a port for another session).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Elements {
    ports: BTreeSet<SocketAddr>,
    pairs: BTreeMap<SocketAddr, Vec<(u64, SocketAddr)>>,
}

impl Elements {
    /// No element.
    pub fn none() -> Self {
        Self::default()
    }

    /// These elements with `port`, whose pair is not known.
    pub fn with_port(mut self, port: SocketAddr) -> Self {
        self.ports.insert(port);
        self
    }

    /// These elements with `a` and `b` forwarding to each other from
    /// `from_ms` on.
    pub fn with_pair(mut self, a: SocketAddr, b: SocketAddr, from_ms: u64) -> Self {
        for (port, other) in [(a, b), (b, a)] {
            self.ports.insert(port);
            let list = self.pairs.entry(port).or_default();
            let at = list.partition_point(|(since, _)| *since <= from_ms);
            list.insert(at, (from_ms, other));
        }
        self
    }

    pub fn is_empty(&self) -> bool {
        self.ports.is_empty()
    }

    /// Whether `at` is a port of an element.
    pub fn is_port(&self, at: SocketAddr) -> bool {
        self.ports.contains(&at)
    }

    /// The port `port` forwards to and from at `at_ms`: the latest pair
    /// stated for it by then.
    pub fn paired(&self, port: SocketAddr, at_ms: u64) -> Option<SocketAddr> {
        let list = self.pairs.get(&port)?;
        let stated = list.partition_point(|(since, _)| *since <= at_ms);
        list.get(stated.checked_sub(1)?).map(|(_, other)| *other)
    }
}
