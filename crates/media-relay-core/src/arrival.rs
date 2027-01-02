//! A datagram's arrival at a side's port of any session: opened in place
//! where the side is secured, then decided as one in the clear is.

use std::net::SocketAddr;
use std::time::Duration;

use rtp_wire::{demux, Demux};

use crate::answers::{DropReason, Unsealed};
use crate::config::RelayConfig;
use crate::datagram::dropped;
use crate::ids::{Component, LocalPort, Place, Side};
use crate::inbound::{Inbound, Opened};
use crate::leaving::Leaving;
use crate::outbound::Said;
use crate::reports::Sent;
use crate::security::Security;
use crate::session::{Session, SideState};
use crate::sessions::MediaSessions;

/// Where the bytes of a datagram are, once the core had it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Carried {
    /// As they were given: none was read or changed.
    AsGiven,
    /// The whole of the room given beside them.
    InRoom,
}

/// What becomes of one datagram that arrived ([`MediaSessions::arrive`]).
#[derive(Debug)]
pub enum Arrival {
    /// Send it on, later.
    Forward(Forward),
    /// Drop it; the reason is counted.
    Drop(DropReason),
}

/// A datagram to send on from local port `from` to `to`, its bytes in the
/// clear: to be sealed ([`MediaSessions::seal`]) as it leaves.
#[derive(Debug)]
pub struct Forward {
    pub from: LocalPort,
    pub to: SocketAddr,
    pub carried: Carried,
    pub leaving: Leaving,
}

/// What becomes of one datagram that leaves as it is decided
/// ([`MediaSessions::cross`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Crossing {
    /// Send the bytes of `carried` from local port `from` to `to`.
    Send { from: LocalPort, to: SocketAddr, carried: Carried },
    /// Drop it; the reason is counted.
    Drop(DropReason),
    /// Decided, and not to be sent; the reason is counted.
    Unsealed(Unsealed),
}

/// What of an arrival its decision reads.
struct Arrived {
    place: Place,
    src: SocketAddr,
    now: Duration,
}

impl MediaSessions {
    /// `datagram`, from `src`, arrived at `now` on the port at `place`, decided.
    /// What it is once opened is left in `room`, whose bytes before are not
    /// read.
    ///
    /// The steps are, in this order, each reached only by a datagram the one
    /// before lets through: the port (a side the session holds), the source
    /// (`source`), where a learned side learns, the destination, the session's
    /// activity. At a secured side's port a side whose source is stated hears
    /// its source alone, then come the authentication and the replay window,
    /// then all the others (ADR-0093 §5). One of them that refuses the datagram
    /// counts it, and nothing else of it is kept. An authentic datagram is taken
    /// whatever becomes of it after: one withheld keeps its source's rollover
    /// counter going.
    ///
    /// A datagram taken leaves from the other side's port of the same component
    /// toward that side's far party of it, but RTP toward a side whose stated
    /// direction receives nothing (`SendOnly`, `Inactive`), which is withheld.
    /// One forwarded, RTP or RTCP, is activity: the session's last activity
    /// moves up to `now`, never back, here toward a side in the clear and as it
    /// is [sealed](Self::seal) toward a secured one. One dropped, or not sealed,
    /// is none.
    ///
    /// A session whose sides are both in the clear has its RTP told from RTCP by
    /// the port, and its bytes read for the statistics alone. Where either side is secured they are told by
    /// their bytes (RFC 5761 §4), so RTCP on a shared port is not withheld,
    /// nor RTP on the RTCP port let through.
    pub fn arrive(
        &mut self,
        place: Place,
        src: SocketAddr,
        datagram: &[u8],
        room: &mut Vec<u8>,
        now: Duration,
    ) -> Arrival {
        let arrived = Arrived { place, src, now };
        let held = self.sessions.get_mut(&place.session);
        let decided = held.and_then(|held| held.arrive(&arrived, datagram, room, &self.config));
        decided.unwrap_or_else(|| Arrival::Drop(self.unknown_port()))
    }

    /// [`arrive`](Self::arrive), then [`seal`](Self::seal), as one step: the
    /// datagram is sent at once, or never.
    pub fn cross(
        &mut self,
        place: Place,
        src: SocketAddr,
        datagram: &[u8],
        room: &mut Vec<u8>,
        now: Duration,
    ) -> Crossing {
        let arrived = Arrived { place, src, now };
        let held = self.sessions.get_mut(&place.session);
        let crossed = held.and_then(|held| held.cross(&arrived, datagram, room, &self.config));
        crossed.unwrap_or_else(|| Crossing::Drop(self.unknown_port()))
    }

    fn unknown_port(&mut self) -> DropReason {
        self.dropped_unknown_port = self.dropped_unknown_port.saturating_add(1);
        DropReason::UnknownPort
    }
}

impl Session {
    /// [`MediaSessions::cross`]; `None` when the datagram's side holds no port.
    fn cross(
        &mut self,
        arrived: &Arrived,
        datagram: &[u8],
        room: &mut Vec<u8>,
        config: &RelayConfig,
    ) -> Option<Crossing> {
        if self.security.is_none() {
            let Arrived { place, src, now } = *arrived;
            return Some(match self.decide(place, src, datagram, now, config)? {
                Ok((from, to)) => Crossing::Send { from, to, carried: Carried::AsGiven },
                Err(reason) => Crossing::Drop(reason),
            });
        }
        let forward = match self.arrive_secured(arrived, datagram, room, config)? {
            Arrival::Drop(reason) => return Some(Crossing::Drop(reason)),
            Arrival::Forward(forward) => forward,
        };
        let Forward { from, to, carried, leaving } = forward;
        Some(match self.seal(&leaving, carried, datagram, room) {
            Ok(carried) => Crossing::Send { from, to, carried },
            Err(why) => Crossing::Unsealed(why),
        })
    }

    /// The decision on `datagram`, counted; `None` when its side holds no port.
    fn arrive(
        &mut self,
        arrived: &Arrived,
        datagram: &[u8],
        room: &mut Vec<u8>,
        config: &RelayConfig,
    ) -> Option<Arrival> {
        if self.security.is_some() {
            return self.arrive_secured(arrived, datagram, room, config);
        }
        let Arrived { place, src, now } = *arrived;
        Some(match self.decide(place, src, datagram, now, config)? {
            Err(reason) => Arrival::Drop(reason),
            Ok((from, to)) => {
                let leaving = Leaving::in_the_clear(place, now);
                Arrival::Forward(Forward { from, to, carried: Carried::AsGiven, leaving })
            }
        })
    }

    fn arrive_secured(
        &mut self,
        arrived: &Arrived,
        datagram: &[u8],
        room: &mut Vec<u8>,
        config: &RelayConfig,
    ) -> Option<Arrival> {
        let Arrived { place, now, .. } = *arrived;
        let Security { a, b } = self.security.as_deref_mut()?;
        let (arrival, departure, keys, toward) = match place.side {
            Side::A => (&mut self.a, &mut self.b, a, b),
            Side::B => (&mut self.b, &mut self.a, b, a),
        };
        let arrival = arrival.as_mut()?;
        let party = arrival.facing.party;
        let inbound = keys.outbound.is_some().then_some(&mut keys.inbound);
        let refused = |arrival: &mut SideState, reason| {
            Some(Arrival::Drop(dropped(&mut arrival.counters, reason)))
        };
        let taken = arrival.take(arrived, datagram, room, inbound, config);
        let (kind, carried) = match taken {
            Ok(taken) => taken,
            Err(reason) => return refused(arrival, reason),
        };
        let is_rtcp = kind == Demux::Rtcp;
        arrival.counters.took(datagram.len(), is_rtcp);
        let plain = carried.bytes(datagram, room);
        arrival.statistics.took(kind, datagram.len(), plain, party, now);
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
            departure.counters.sends(plain.len(), is_rtcp);
            let (sent, party) = (Sent::of(kind, plain), departure.facing.party);
            departure.statistics.sends(kind, plain.len(), sent, party, now);
            self.last_activity = self.last_activity.max(now);
        }
        let leaving = Leaving::toward(place, toward.epoch, Said { arrived: now, party });
        let from = departure.ports.port(place.component);
        Some(Arrival::Forward(Forward { from, to, carried, leaving }))
    }
}

impl Carried {
    /// The bytes themselves, of `given` and the `room` beside it.
    pub fn bytes<'b>(self, given: &'b [u8], room: &'b [u8]) -> &'b [u8] {
        match self {
            Self::AsGiven => given,
            Self::InRoom => room,
        }
    }
}

impl SideState {
    /// What `datagram` is once the side takes it, and where its bytes are in the
    /// clear. Nothing of one refused moves the side; `inbound` is `None` on a
    /// side in the clear.
    fn take(
        &mut self,
        &Arrived { place, src, now }: &Arrived,
        datagram: &[u8],
        room: &mut Vec<u8>,
        inbound: Option<&mut Inbound>,
        config: &RelayConfig,
    ) -> Result<(Demux, Carried), DropReason> {
        let Some(inbound) = inbound else {
            self.admit(place.component, src, now, config)?;
            return Ok((demux(datagram), Carried::AsGiven));
        };
        self.looks_at(place.component, src, config)?;
        let Opened { kind, len, newest } = inbound.open(copied(datagram, room), now)?;
        room.truncate(len);
        if newest {
            self.follow(place.component, src);
        }
        Ok((kind, Carried::InRoom))
    }

    /// [`destination`](Self::destination) of a datagram known to be `kind`, told
    /// by that on either port: RTCP is sent whatever the party's direction
    /// (RFC 3264 §5.1), and RTP is withheld from one that receives nothing.
    fn destination_of(&self, component: Component, kind: Demux) -> Result<SocketAddr, DropReason> {
        let Some(far) = self.stated.filter(|far| !far.closes()) else {
            return self.destination(component);
        };
        match kind {
            Demux::Rtp if !far.direction.receives() => Err(DropReason::Withheld),
            Demux::Rtp | Demux::Rtcp => self.far_of(component).ok_or(DropReason::NoDestination),
            Demux::Neither => self.destination(component),
        }
    }
}

/// `datagram`, in `room`: in no memory of its own once the room was as long.
pub(crate) fn copied<'r>(datagram: &[u8], room: &'r mut Vec<u8>) -> &'r mut [u8] {
    room.clear();
    room.extend_from_slice(datagram);
    room
}
