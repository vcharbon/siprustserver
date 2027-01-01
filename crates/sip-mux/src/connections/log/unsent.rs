//! The messages a party had no connection to send on.

use std::collections::BTreeSet;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::SocketAddr;

use super::{ConnectionLog, Ended, Loss, KEPT};

/// The longest a message waits for its connection and still counts as sent: the time after
/// which a request would go again over datagrams (RFC 3261 §17.1.1.1, T1).
const HELD_AT_MOST_MS: i64 = 500;

/// The messages that waited on a connection that never opened, each by its party and the
/// hash of its bytes.
pub(super) type Unsent = BTreeSet<(SocketAddr, u64)>;

fn hash_of(message: &[u8]) -> u64 {
    let mut hasher = DefaultHasher::new();
    message.hash(&mut hasher);
    hasher.finish()
}

impl ConnectionLog {
    /// `message` of `party` waited on a connection that never opened. Of a run that loses
    /// many, the first [`KEPT`] are known.
    pub(in crate::connections) fn never_left(&self, party: SocketAddr, message: &[u8]) {
        let of_party = (party, hash_of(message));
        let mut events = self.events.lock().expect("the events");
        if events.unsent.len() < KEPT {
            events.unsent.insert(of_party);
        }
    }

    /// The end of the connection `party` had none in place of when it sent `message` to
    /// `to` at `at_ms`: the message never left, or waited longer than
    /// [`HELD_AT_MOST_MS`]. `None` for one sent on a connection, whatever became of it.
    pub fn had_no_connection(
        &self,
        (party, to): (SocketAddr, SocketAddr),
        message: &[u8],
        at_ms: i64,
    ) -> Option<Loss> {
        let events = self.events.lock().expect("the events");
        let never_left = events.unsent.contains(&(party, hash_of(message)));
        let held = |ended: &&Ended| {
            let Loss { at_ms: from, again_after_ms, .. } = ended.loss;
            let again = again_after_ms.map(|after| from.saturating_add(after));
            let is_late = |again: i64| again.saturating_sub(at_ms) > HELD_AT_MOST_MS;
            at_ms > from && again.is_none_or(is_late)
        };
        let of_pair = |ended: &&Ended| (ended.loss.party, ended.loss.to) == (party, to);
        let mut ends = events.ended.iter().rev().filter(of_pair);
        let met = ends.find(|ended| ended.leaves_none_at(at_ms) && (never_left || held(ended)));
        met.map(|ended| ended.loss.clone())
    }
}
