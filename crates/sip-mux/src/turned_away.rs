//! The connections to its endpoints this side did not take for a limit of its own.

use sip_net::stream::{CloseReason, StreamCounters, TurnedAway};

use super::MuxCore;
use crate::connections::OWN_LIMITS;

impl MuxCore {
    /// How many connections this side closed for having too many, too fast, too slow to
    /// secure or too much unread on one: none of the other ends' making.
    pub fn turned_away(&self) -> u64 {
        self.counted(of)
    }

    /// How many times this side could take no connection, for want of a descriptor for one.
    /// One that waits is tried again and again: these are no count of connections.
    pub fn accept_failures(&self) -> u64 {
        self.counted(|counted| counted.accept_errors)
    }

    fn counted(&self, count: impl Fn(&StreamCounters) -> u64) -> u64 {
        let counted = self.endpoints.values().filter_map(|at| at.endpoint.stream_counters());
        counted.map(|counted| count(&counted)).fold(0, u64::saturating_add)
    }
}

fn of(counted: &StreamCounters) -> u64 {
    let at_the_door = TurnedAway::ALL.into_iter().map(|reason| counted.turned_away(reason));
    let unsecured = OWN_LIMITS.into_iter().map(|reason| counted.insecure(reason));
    let unread = std::iter::once(counted.closed(CloseReason::InboundFull));
    at_the_door.chain(unsecured).chain(unread).fold(0, u64::saturating_add)
}
