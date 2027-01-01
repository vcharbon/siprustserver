//! A datagram's arrival at a side's port, decided by its session alone.

use std::net::SocketAddr;
use std::time::Duration;

use crate::answers::{DropReason, Verdict};
use crate::config::RelayConfig;
use crate::counters::SideCounters;
use crate::ids::{Component, Place, Side};
use crate::session::Session;
use crate::sessions::MediaSessions;

impl MediaSessions {
    /// `datagram`, from `src`, arrived at `now` on the port at `place`. Its
    /// steps, in this order, each reached only by a datagram the one before
    /// lets through: the port (a side the session holds), the source
    /// (`source`), where a learned side learns, the destination, the
    /// session's activity. No byte of it is read: a session with a secured
    /// side is served by [`arrive`](Self::arrive), and here it takes none,
    /// each dropped as [`NotAuthentic`](DropReason::NotAuthentic).
    ///
    /// A port takes a datagram only from its side's stated address of the
    /// port's component, or, on a learned side, from the sources its window
    /// admits, whatever the directions. A datagram it takes leaves from the
    /// other side's port of the same component toward that side's far party
    /// of it, but RTP toward a side whose stated direction receives nothing
    /// (`SendOnly`, `Inactive`), which is withheld. A datagram forwarded, RTP
    /// or RTCP, is activity: the session's last activity moves up to `now`,
    /// never back. A datagram dropped, for any reason, is none.
    pub fn on_datagram(
        &mut self,
        place: Place,
        src: SocketAddr,
        datagram: &[u8],
        now: Duration,
    ) -> Verdict {
        let Place { session, side, component } = place;
        let verdict = self
            .sessions
            .get_mut(&session)
            .and_then(|held| held.on_unread((side, component), src, datagram, now, &self.config));
        verdict.unwrap_or_else(|| {
            self.dropped_unknown_port = self.dropped_unknown_port.saturating_add(1);
            Verdict::Drop(DropReason::UnknownPort)
        })
    }
}

impl Session {
    /// [`decide`](Self::decide), or the refusal of a session with a secured side.
    fn on_unread(
        &mut self,
        (side, component): (Side, Component),
        src: SocketAddr,
        datagram: &[u8],
        now: Duration,
        config: &RelayConfig,
    ) -> Option<Verdict> {
        if self.security.is_none() {
            return self.decide((side, component), src, datagram.len(), now, config);
        }
        let arrival = self.side_slot(side).as_mut()?;
        Some(dropped(&mut arrival.counters, DropReason::NotAuthentic))
    }

    /// The verdict on a datagram of `len` bytes, counted, in a session whose
    /// sides are both in the clear; `None` when `side` holds no port.
    pub(crate) fn decide(
        &mut self,
        (side, component): (Side, Component),
        src: SocketAddr,
        len: usize,
        now: Duration,
        config: &RelayConfig,
    ) -> Option<Verdict> {
        let (arrival, departure) = match side {
            Side::A => (&mut self.a, &mut self.b),
            Side::B => (&mut self.b, &mut self.a),
        };
        let arrival = arrival.as_mut()?;
        if let Err(reason) = arrival.admit(component, src, now, config) {
            return Some(dropped(&mut arrival.counters, reason));
        }
        arrival.counters.received.add(len);
        let Some(departure) = departure.as_mut() else {
            return Some(dropped(&mut arrival.counters, DropReason::NoDestination));
        };
        let to = match departure.destination(component) {
            Ok(to) => to,
            Err(reason) => return Some(dropped(&mut arrival.counters, reason)),
        };
        departure.counters.sent.add(len);
        self.last_activity = self.last_activity.max(now);
        Some(Verdict::Forward { from: departure.ports.port(component), to })
    }
}

/// The verdict of a datagram dropped for `reason`, counted on the side it
/// arrived on.
pub(crate) fn dropped(counters: &mut SideCounters, reason: DropReason) -> Verdict {
    let counter = match reason {
        DropReason::StrictSource => &mut counters.dropped_strict_source,
        DropReason::NotStated => &mut counters.dropped_not_stated,
        DropReason::NoDestination => &mut counters.dropped_no_destination,
        DropReason::Withheld => &mut counters.dropped_withheld,
        DropReason::Malformed => &mut counters.dropped_malformed,
        DropReason::NotAuthentic => &mut counters.dropped_not_authentic,
        DropReason::Replayed => &mut counters.dropped_replayed,
        DropReason::KeySpent => &mut counters.dropped_key_spent,
        DropReason::UnknownPort => return Verdict::Drop(reason),
    };
    *counter = counter.saturating_add(1);
    Verdict::Drop(reason)
}
