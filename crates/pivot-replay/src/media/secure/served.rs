//! The system's keys that served, and where: one that moves states a key it
//! never had (RFC 4568 §7.1.4). Pure.

use std::net::SocketAddr;
use std::num::NonZeroU16;

use srtp::{MasterKey, Protector};

/// The sources of a context made to compare its key: it protects nothing.
const NO_SOURCE: NonZeroU16 = NonZeroU16::MIN;

/// Whether two keys are one, whatever the lifetime and the MKI stated with
/// each.
pub(super) fn is_same(one: MasterKey, other: &MasterKey) -> bool {
    Protector::new(one, NO_SOURCE).holds(other)
}

/// A key an answer settled: the place of its offer among the leg's, and the
/// system's address in that exchange.
struct Of {
    nth: u64,
    at: Option<SocketAddr>,
    key: Protector,
}

/// The system's keys on a leg so far.
#[derive(Default)]
pub(super) struct Served(Vec<Of>);

impl Served {
    /// Whether `key`, which the system states once it moved to `at` in the
    /// exchange of the leg's `nth` offer, served before. A callee of a forked
    /// INVITE that answers again as it did has not moved.
    pub(super) fn had(&self, nth: u64, at: Option<SocketAddr>, key: &MasterKey) -> bool {
        let again = |of: &Of| (of.nth, of.at) == (nth, at);
        self.0.iter().any(|of| of.key.holds(key) && !again(of))
    }

    pub(super) fn add(&mut self, nth: u64, at: Option<SocketAddr>, key: MasterKey) {
        if self.0.iter().any(|of| (of.nth, of.at) == (nth, at) && of.key.holds(&key)) {
            return;
        }
        self.0.push(Of { nth, at, key: Protector::new(key, NO_SOURCE) });
    }

    /// The leg's `nth` offer was refused: what an early answer to it settled
    /// never was (RFC 3264 §8).
    pub(super) fn undo(&mut self, nth: u64) {
        self.0.retain(|of| of.nth != nth);
    }
}
