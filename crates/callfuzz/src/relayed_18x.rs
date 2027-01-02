//! Each 18x a destination sent reaches the caller (RFC 3261 §16.7 step 5),
//! judged on a call's wire alone, at the system ([`judge`]). A lane judges the
//! calls whose system was asked neither to hide nor to change an 18x.
//!
//! A reliable 18x (RFC 3262) is owed on every network, and so is any 18x of a
//! call that lost no datagram. An unreliable one nobody repeats: on a call that
//! lost a datagram it is held to the run's share ([`Tolerated`]). An 18x the
//! network lost on either side of the system was relayed as far as the system
//! could, and is never one missing.

use std::net::SocketAddr;

use crate::out::{Datagram, Finding};

/// The check these findings are of.
pub const RELAYED_18X: &str = "relayed_18x";

/// What the 18x of one call showed.
#[derive(Debug, Clone, Default)]
pub struct Relayed {
    /// The 18x owed to the caller, relayed or not.
    pub owed: u64,
    /// The missing ones the call fails for.
    pub breaches: Vec<Finding>,
    /// The unreliable ones of a call that lost a datagram.
    pub tolerated: Tolerated,
}

/// The unreliable 18x of a run's calls that lost a datagram: how many were
/// owed, and a finding for each one the system never relayed.
#[derive(Debug, Clone, Default)]
pub struct Tolerated {
    pub owed: u64,
    pub missing: Vec<Finding>,
}

impl Tolerated {
    /// These and the ones of another call.
    pub fn add(&mut self, other: Tolerated) {
        self.owed += other.owed;
        self.missing.extend(other.missing);
    }

    /// What the run fails for: nothing while the missing ones stay within the
    /// share tolerated, every one of them past it.
    pub fn breaches(self) -> Vec<Finding> {
        Vec::new()
    }
}

/// What the system at `sut` did with the 18x of the finished call `sent`, a
/// datagram taking `transit_ms` from one end to the other.
pub fn judge(_sent: &[Datagram], _sut: SocketAddr, _transit_ms: u64) -> Relayed {
    Relayed::default()
}

#[cfg(test)]
#[path = "relayed_18x_tests.rs"]
mod tests;
