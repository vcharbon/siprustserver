//! The connections to its endpoints this side did not take for a limit of its own.

use sip_net::stream::{Insecure, StreamCounters, TurnedAway};

use super::MuxCore;

impl MuxCore {
    /// How many connections the other ends opened, or tried to, that this side closed unread
    /// for having too many, too fast, or no room for one more: none of their making.
    pub fn turned_away(&self) -> u64 {
        let counted = self.endpoints.values().filter_map(|at| at.endpoint.stream_counters());
        counted.map(|counted| of(&counted)).fold(0, u64::saturating_add)
    }
}

fn of(counted: &StreamCounters) -> u64 {
    let at_the_door = TurnedAway::ALL.into_iter().map(|reason| counted.turned_away(reason));
    let others = [counted.insecure(Insecure::Crowded), counted.accept_errors];
    at_the_door.chain(others).fold(0, u64::saturating_add)
}
