//! A relay as its shell composes one of the core's two states, with nothing
//! bound: one directory, one media owner, and for each port the place it was
//! last bound at. A port whose session is released keeps that place until
//! the session's side is bound again.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use media_relay_core::{
    AllocateError, Carried, Component, Crossing, Directory, DropReason, ExpectFarError, FarAddress,
    FarChange, InterfaceId, MediaSessions, Notice, Place, PortPair, RelayConfig, RelayCounters,
    Release, SessionId, SessionReport, Side,
};

/// The place of a port no side was bound at: of a session never held.
const NOWHERE: Place =
    Place { session: SessionId(u64::MAX), side: Side::A, component: Component::Rtp };

/// What becomes of a datagram at a port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Forward { from: u16, to: SocketAddr },
    Drop(DropReason),
}

pub struct Relay {
    pub directory: Directory,
    pub media: MediaSessions,
    places: BTreeMap<u16, Place>,
}

impl Relay {
    pub fn new(config: RelayConfig) -> Self {
        Self {
            directory: Directory::new(config.clone()),
            media: MediaSessions::new(config),
            places: BTreeMap::new(),
        }
    }

    pub fn next_pair(&self) -> Option<PortPair> {
        self.directory.next_pair(InterfaceId::FIRST)
    }

    pub fn set_aside_next(&mut self) -> Option<PortPair> {
        self.directory.set_aside_next(InterfaceId::FIRST)
    }

    pub fn ports_of(&self, session: SessionId, side: Side) -> Option<PortPair> {
        self.directory.ports_of(session, side).map(|ports| ports.pair)
    }

    pub fn allocate(
        &mut self,
        session: SessionId,
        side: Side,
        now: Duration,
    ) -> Result<PortPair, AllocateError> {
        let ports = self.directory.allocate(session, side, InterfaceId::FIRST)?;
        self.media.open_side(session, side, ports, now);
        self.places.retain(|_, place| (place.session, place.side) != (session, side));
        for component in [Component::Rtp, Component::Rtcp] {
            self.places.insert(ports.pair.port(component), Place { session, side, component });
        }
        Ok(ports.pair)
    }

    pub fn expect_far(
        &mut self,
        session: SessionId,
        side: Side,
        far: FarAddress,
        now: Duration,
    ) -> Result<FarChange, ExpectFarError> {
        self.media.expect_far(session, side, far, now)
    }

    pub fn release(&mut self, session: SessionId) -> Release {
        self.directory.release(session);
        self.media.close(session)
    }

    pub fn query(&self, session: SessionId) -> Option<SessionReport> {
        self.media.query(session)
    }

    /// A datagram of `len` bytes at `port`.
    pub fn on_datagram(
        &mut self,
        port: u16,
        src: SocketAddr,
        len: usize,
        now: Duration,
    ) -> Verdict {
        self.on_bytes(port, src, &vec![0x80; len], now)
    }

    /// `datagram` at `port`.
    pub fn on_bytes(
        &mut self,
        port: u16,
        src: SocketAddr,
        datagram: &[u8],
        now: Duration,
    ) -> Verdict {
        let place = self.places.get(&port).copied().unwrap_or(NOWHERE);
        match self.media.cross(place, src, datagram, &mut Vec::new(), now) {
            Crossing::Send { from, to, carried: Carried::AsGiven } => {
                Verdict::Forward { from: from.port, to }
            }
            Crossing::Drop(reason) => Verdict::Drop(reason),
            other => panic!("nothing is secured here: {other:?}"),
        }
    }

    pub fn next_deadline(&self) -> Option<Duration> {
        self.media.next_deadline()
    }

    pub fn poll_inactivity(&mut self, now: Duration) -> Vec<Notice> {
        let due = self.media.due(now);
        due.into_iter().filter_map(|session| self.media.inactive(session, now)).collect()
    }

    pub fn counters(&self) -> RelayCounters {
        RelayCounters {
            dropped_unknown_port: self.media.dropped_unknown_port(),
            sessions: self.directory.sessions(),
            free_pairs: self.directory.free_pairs(),
        }
    }
}
