//! The messages a party had no connection to send on.

use std::collections::BTreeSet;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::SocketAddr;

use super::{ConnectionLog, KEPT};

/// The messages that never left, each by its party and the hash of its bytes.
pub(super) type Unsent = BTreeSet<(SocketAddr, u64)>;

fn hash_of(message: &[u8]) -> u64 {
    let mut hasher = DefaultHasher::new();
    message.hash(&mut hasher);
    hasher.finish()
}

impl ConnectionLog {
    /// The endpoint of `party` gave `message` to `to` back unsent. A party with a connection
    /// of its own open there had one: the system does not read it. Of a run that loses many,
    /// the first 10,000 are known.
    pub(in crate::connections) fn never_left(
        &self,
        (party, to): (SocketAddr, SocketAddr),
        message: &[u8],
    ) {
        let mut events = self.events.lock().expect("the events");
        let is_open = events.own.get(&(party, to)).is_some_and(|standing| standing.open > 0);
        if !is_open && events.unsent.len() < KEPT {
            events.unsent.insert((party, hash_of(message)));
        }
    }

    /// Whether `party` had no connection to send `message` on, so that it never left.
    pub fn had_none(&self, party: SocketAddr, message: &[u8]) -> bool {
        self.events.lock().expect("the events").unsent.contains(&(party, hash_of(message)))
    }
}
