//! A datagram's arrival at a side's port of any session: opened in place
//! where the side is secured, then decided as one in the clear is.

use std::net::SocketAddr;
use std::time::Duration;

use rtp_wire::{demux, Demux};

use crate::answers::{DropReason, Verdict};
use crate::config::RelayConfig;
use crate::datagram::dropped;
use crate::ids::{Component, Place, Side};
use crate::inbound::{Inbound, Opened};
use crate::leaving::Leaving;
use crate::security::Security;
use crate::session::{Session, SideState};
use crate::sessions::MediaSessions;

/// What becomes of one datagram that arrived.
#[derive(Debug)]
pub enum Arrival {
    /// Send it on.
    Forward(Forward),
    /// Drop it; the reason is counted.
    Drop(DropReason),
}

/// A datagram to send on, in the clear in the first `len` bytes of the buffer
/// it arrived in: to be sealed ([`MediaSessions::seal`]) as it leaves, then sent
/// from local port `from` to `to`.
#[derive(Debug)]
pub struct Forward {
    pub from: u16,
    pub to: SocketAddr,
    pub len: usize,
    pub leaving: Leaving,
}

/// What of an arrival its decision reads.
struct Arrived {
    place: Place,
    src: SocketAddr,
    now: Duration,
}

impl MediaSessions {
    /// `datagram`, from `src`, arrived at `now` on the port at `place`, decided
    /// as [`on_datagram`](Self::on_datagram) says; a session whose sides are both
    /// in the clear is read no byte of.
    ///
    /// At a secured side's port the steps are, in this order: the port, the
    /// source of a side whose source is stated, the authentication and the
    /// replay window, then all the others (ADR-0093 §5). One of them that
    /// refuses the datagram counts it, and nothing else of it is kept. An
    /// authentic datagram is taken whatever becomes of it after: one withheld
    /// keeps its source's rollover counter going.
    ///
    /// RTP is told from RTCP by its bytes where either side is secured (RFC 5761
    /// §4), so RTCP on a shared port is not withheld.
    pub fn arrive(
        &mut self,
        place: Place,
        src: SocketAddr,
        datagram: &mut [u8],
        now: Duration,
    ) -> Arrival {
        let arrived = Arrived { place, src, now };
        let held = self.sessions.get_mut(&place.session);
        let decided = held.and_then(|held| held.arrive(&arrived, datagram, &self.config));
        decided.unwrap_or_else(|| {
            self.dropped_unknown_port = self.dropped_unknown_port.saturating_add(1);
            Arrival::Drop(DropReason::UnknownPort)
        })
    }
}

impl Session {
    /// The decision on `datagram`, counted; `None` when its side holds no port.
    fn arrive(
        &mut self,
        arrived: &Arrived,
        datagram: &mut [u8],
        config: &RelayConfig,
    ) -> Option<Arrival> {
        if self.security.is_some() {
            return self.arrive_secured(arrived, datagram, config);
        }
        let Arrived { place, src, now } = *arrived;
        let at = (place.side, place.component);
        let verdict = self.decide(at, src, datagram.len(), now, config)?;
        Some(match verdict {
            Verdict::Drop(reason) => Arrival::Drop(reason),
            Verdict::Forward { from, to } => {
                let leaving = Leaving::in_the_clear(place.session, place.side.other(), now);
                Arrival::Forward(Forward { from, to, len: datagram.len(), leaving })
            }
        })
    }

    fn arrive_secured(
        &mut self,
        arrived: &Arrived,
        datagram: &mut [u8],
        config: &RelayConfig,
    ) -> Option<Arrival> {
        let Arrived { place, now, .. } = *arrived;
        let Security { a, b } = self.security.as_deref_mut()?;
        let (arrival, departure, keys, toward) = match place.side {
            Side::A => (&mut self.a, &mut self.b, a, b),
            Side::B => (&mut self.b, &mut self.a, b, a),
        };
        let arrival = arrival.as_mut()?;
        let inbound = keys.outbound.is_some().then_some(&mut keys.inbound);
        let refused = |arrival: &mut SideState, reason| {
            dropped(&mut arrival.counters, reason);
            Some(Arrival::Drop(reason))
        };
        let received = datagram.len();
        let taken = arrival.take(arrived, datagram, inbound, config);
        let (kind, len) = match taken {
            Ok(taken) => taken,
            Err(reason) => return refused(arrival, reason),
        };
        arrival.counters.received.add(received);
        let Some(departure) = departure.as_mut() else {
            return refused(arrival, DropReason::NoDestination);
        };
        if kind == Demux::Neither && toward.outbound.is_some() {
            return refused(arrival, DropReason::Malformed);
        }
        let to = match departure.destination_of(place.component, kind) {
            Ok(to) => to,
            Err(reason) => return refused(arrival, reason),
        };
        if toward.outbound.is_none() {
            departure.counters.sent.add(len);
        }
        self.last_activity = self.last_activity.max(now);
        let leaving = Leaving::new(place.session, place.side.other(), toward.epoch, now);
        let from = departure.ports.port(place.component);
        Some(Arrival::Forward(Forward { from, to, len, leaving }))
    }
}

impl SideState {
    /// What `datagram` is once the side takes it, and the bytes it holds in the
    /// clear. Nothing of one refused moves the side; `inbound` is `None` on a
    /// side in the clear.
    fn take(
        &mut self,
        &Arrived { place, src, now }: &Arrived,
        datagram: &mut [u8],
        inbound: Option<&mut Inbound>,
        config: &RelayConfig,
    ) -> Result<(Demux, usize), DropReason> {
        let Some(inbound) = inbound else {
            self.admit(place.component, src, now, config)?;
            return Ok((demux(datagram), datagram.len()));
        };
        self.looks_at(place.component, src, config)?;
        let Opened { kind, len, newest } = inbound.open(datagram, now)?;
        if newest {
            self.follow(place.component, src);
        }
        Ok((kind, len))
    }

    /// [`destination`](Self::destination) of a datagram known to be `kind`: RTCP
    /// is sent on a shared port whatever the party's direction (RFC 3264 §5.1).
    fn destination_of(&self, component: Component, kind: Demux) -> Result<SocketAddr, DropReason> {
        let open = self.stated.filter(|far| !far.closes());
        match self.destination(component) {
            Err(DropReason::Withheld) if kind == Demux::Rtcp && open.is_some() => {
                self.far_of(component).ok_or(DropReason::NoDestination)
            }
            destination => destination,
        }
    }
}
