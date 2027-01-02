//! The decision on a datagram of a session whose sides are both in the clear.

use std::net::SocketAddr;
use std::time::Duration;

use rtp_wire::demux;

use crate::answers::DropReason;
use crate::config::RelayConfig;
use crate::counters::SideCounters;
use crate::ids::{Component, LocalPort, Place, Side};
use crate::reports::Sent;
use crate::session::Session;

impl Session {
    /// Where `datagram` leaves from and goes, or why it is
    /// dropped, counted, in a session whose sides are both in the clear; `None`
    /// when its side holds no port.
    pub(crate) fn decide(
        &mut self,
        Place { side, component, .. }: Place,
        src: SocketAddr,
        datagram: &[u8],
        now: Duration,
        config: &RelayConfig,
    ) -> Option<Result<(LocalPort, SocketAddr), DropReason>> {
        let (arrival, departure) = match side {
            Side::A => (&mut self.a, &mut self.b),
            Side::B => (&mut self.b, &mut self.a),
        };
        let arrival = arrival.as_mut()?;
        if let Err(reason) = arrival.admit(component, src, now, config) {
            return Some(Err(dropped(&mut arrival.counters, reason)));
        }
        let is_rtcp = component == Component::Rtcp;
        let (len, kind) = (datagram.len(), demux(datagram));
        arrival.counters.took(len, is_rtcp);
        arrival.statistics.took(kind, len, datagram, arrival.facing.party, now);
        let Some(departure) = departure.as_mut() else {
            return Some(Err(dropped(&mut arrival.counters, DropReason::NoDestination)));
        };
        let to = match departure.destination(component) {
            Ok(to) => to,
            Err(reason) => return Some(Err(dropped(&mut arrival.counters, reason))),
        };
        departure.counters.sends(len, is_rtcp);
        let (sent, party) = (Sent::of(kind, datagram), departure.facing.party);
        departure.statistics.sends(kind, len, sent, party, now);
        self.last_activity = self.last_activity.max(now);
        Some(Ok((departure.ports.port(component), to)))
    }
}

/// `reason`, for which a datagram is dropped, counted on the side it arrived
/// on.
pub(crate) fn dropped(counters: &mut SideCounters, reason: DropReason) -> DropReason {
    let counter = match reason {
        DropReason::StrictSource => &mut counters.dropped_strict_source,
        DropReason::NotStated => &mut counters.dropped_not_stated,
        DropReason::NoDestination => &mut counters.dropped_no_destination,
        DropReason::Withheld => &mut counters.dropped_withheld,
        DropReason::Malformed => &mut counters.dropped_malformed,
        DropReason::NotAuthentic => &mut counters.dropped_not_authentic,
        DropReason::Replayed => &mut counters.dropped_replayed,
        DropReason::KeySpent => &mut counters.dropped_key_spent,
        DropReason::UnknownPort => return reason,
    };
    *counter = counter.saturating_add(1);
    reason
}
