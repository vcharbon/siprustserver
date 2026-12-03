//! A datagram's arrival: the port's source rule (`source`), then forwarding
//! to the other side.

use std::net::SocketAddr;
use std::time::Duration;

use crate::answers::{DropReason, Verdict};
use crate::counters::{RelayCounters, SideCounters};
use crate::ids::Side;
use crate::relay::Relay;
use crate::session::Session;

impl Relay {
    /// A datagram of `len` bytes from `src` arrived at local port `port` at
    /// `now`. The relay reads no byte of it.
    ///
    /// A port takes a datagram only from its side's stated address of the
    /// port's component, or, on a learned side, from the sources its window
    /// admits (`source`), whatever the directions. A datagram it takes leaves from
    /// the other side's port of the same component toward that side's far
    /// party of it, but RTP toward a side whose stated direction receives
    /// nothing (`SendOnly`, `Inactive`), which is withheld. A datagram forwarded,
    /// RTP or RTCP, is activity: the session's last activity moves up to
    /// `now`, never back. A datagram dropped, for any reason, is none.
    pub fn on_datagram(
        &mut self,
        port: u16,
        src: SocketAddr,
        len: usize,
        now: Duration,
    ) -> Verdict {
        let owner = self
            .config
            .pair_of(port)
            .and_then(|(index, component)| self.owners.get(&index).map(|o| (*o, component)));
        let Some(((session_id, side), component)) = owner else {
            return unknown_port(&mut self.counters);
        };
        let Some(Session { a, b, last_activity, .. }) = self.sessions.get_mut(&session_id) else {
            return unknown_port(&mut self.counters);
        };
        let (arrival, departure) = match side {
            Side::A => (a, b),
            Side::B => (b, a),
        };
        let Some(arrival) = arrival.as_mut() else {
            return unknown_port(&mut self.counters);
        };
        if let Err(reason) = arrival.admit(component, src, now) {
            count_drop(&mut arrival.counters, reason);
            return Verdict::Drop(reason);
        }
        arrival.counters.received.add(len);
        let forward = match departure.as_mut() {
            Some(departure) => departure.destination(component).map(|to| {
                departure.counters.sent.add(len);
                Verdict::Forward { from: departure.ports.port(component), to }
            }),
            None => Err(DropReason::NoDestination),
        };
        let forward = match forward {
            Ok(forward) => forward,
            Err(reason) => {
                count_drop(&mut arrival.counters, reason);
                return Verdict::Drop(reason);
            }
        };
        *last_activity = (*last_activity).max(now);
        forward
    }
}

fn count_drop(counters: &mut SideCounters, reason: DropReason) {
    let counter = match reason {
        DropReason::StrictSource => &mut counters.dropped_strict_source,
        DropReason::NotStated => &mut counters.dropped_not_stated,
        DropReason::NoDestination => &mut counters.dropped_no_destination,
        DropReason::Withheld => &mut counters.dropped_withheld,
        DropReason::UnknownPort => return,
    };
    *counter = counter.saturating_add(1);
}

fn unknown_port(counters: &mut RelayCounters) -> Verdict {
    counters.dropped_unknown_port = counters.dropped_unknown_port.saturating_add(1);
    Verdict::Drop(DropReason::UnknownPort)
}
