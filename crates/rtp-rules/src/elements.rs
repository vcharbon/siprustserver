//! The elements that do not touch RTP, as rule 11 reads them: their ports,
//! and which two of them forward to each other from which instant.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

/// The ports of the elements a check judges pass-through on, and their
/// pairs: a packet that reaches one port of a pair leaves by the other. A
/// pair holds from the instant it was stated while both its ports' latest
/// pairs name each other: pairing a port again ends the pair its former
/// partner was in (a relay grants a port to another session).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Elements {
    ports: BTreeSet<SocketAddr>,
    /// As whoever builds them states them, from a relay's own grant or from the
    /// descriptions of a capture's hops: the rules derive no pair. One whose
    /// ports two calls' sessions state is judged by where its copies go, not
    /// against the signalling.
    pairs: BTreeMap<SocketAddr, BTreeMap<u64, SocketAddr>>,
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
    /// `from_ms` on, each in place of any pair it was in before.
    pub fn with_pair(mut self, a: SocketAddr, b: SocketAddr, from_ms: u64) -> Self {
        for (port, other) in [(a, b), (b, a)] {
            self.ports.insert(port);
            self.pairs.entry(port).or_default().insert(from_ms, other);
        }
        self
    }

    /// Whether no element is known.
    pub fn is_empty(&self) -> bool {
        self.ports.is_empty()
    }

    /// Whether `at` is a port of an element.
    pub fn is_port(&self, at: SocketAddr) -> bool {
        self.ports.contains(&at)
    }

    /// Whether a pair names `port`, at any instant.
    pub fn is_paired_ever(&self, port: SocketAddr) -> bool {
        self.pairs.contains_key(&port)
    }

    /// Whether `port` forwards to and from a pair at some instant from
    /// `from_ms` to `until_ms`, both included.
    pub fn is_paired_within(&self, port: SocketAddr, from_ms: u64, until_ms: u64) -> bool {
        let Some(own) = self.pairs.get(&port) else { return false };
        let partners = own.values().filter_map(|other| self.pairs.get(other));
        let changes = own.keys().chain(partners.flat_map(|p| p.keys()));
        let within = changes.copied().filter(|at| from_ms < *at && *at <= until_ms);
        std::iter::once(from_ms).chain(within).any(|at| self.paired(port, at).is_some())
    }

    /// The port `port` forwards to and from at `at_ms`: the latest pair
    /// stated for it by then, when that port's latest names it back.
    pub fn paired(&self, port: SocketAddr, at_ms: u64) -> Option<SocketAddr> {
        let (_, other) = self.latest(port, at_ms)?;
        let (_, back) = self.latest(other, at_ms)?;
        (back == port).then_some(other)
    }

    /// When the latest pair stated for `port` by `at_ms` was stated.
    pub fn paired_since(&self, port: SocketAddr, at_ms: u64) -> Option<u64> {
        self.latest(port, at_ms).map(|(since, _)| since)
    }

    fn latest(&self, port: SocketAddr, at_ms: u64) -> Option<(u64, SocketAddr)> {
        self.pairs.get(&port)?.range(..=at_ms).next_back().map(|(at, other)| (*at, *other))
    }
}
