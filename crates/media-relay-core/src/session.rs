//! A relay session's state: its two sides, each with its ports, the far
//! address its controller states and its counters; and the session's last
//! activity.

use std::net::SocketAddr;
use std::time::Duration;

use crate::answers::DropReason;
use crate::counters::SideCounters;
use crate::direction::Direction;
use crate::ids::{Component, PortPair, Side};

/// The far address a side's controller states: where the far party said it
/// receives, and so sends from (symmetric RTP, RFC 4961): the connection
/// address and port of its SDP.
/// `rtcp` is the RTCP address: an explicit one (RFC 3605), on any IP, or the
/// RTP port plus one (RFC 3550 §11); `None` states no RTCP address.
/// `direction` is the direction the party's SDP states of its stream.
/// `source` is how the side knows the party's source ([`Source`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FarAddress {
    pub rtp: SocketAddr,
    pub rtcp: Option<SocketAddr>,
    pub direction: Direction,
    pub source: Source,
}

/// How a side knows its far party's source.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Source {
    /// The stated address of each component, and no other.
    #[default]
    Stated,
    /// The source the side takes from the datagrams it hears, each
    /// component apart (`crate::LEARNING_WINDOW`).
    Learned,
}

impl FarAddress {
    /// `rtp`, with RTCP on the port above it, sending and receiving, its
    /// source stated; no RTCP address when `rtp` is on port 65535.
    pub fn new(rtp: SocketAddr) -> Self {
        let rtcp = rtp.port().checked_add(1).map(|port| SocketAddr::new(rtp.ip(), port));
        Self { rtp, rtcp, direction: Direction::SendRecv, source: Source::Stated }
    }

    /// This far address, its party stating `direction`.
    pub fn with_direction(self, direction: Direction) -> Self {
        Self { direction, ..self }
    }

    /// This far address, its side knowing the party's source by `source`.
    pub fn with_source(self, source: Source) -> Self {
        Self { source, ..self }
    }

    /// The address of `component`.
    pub(crate) fn of(&self, component: Component) -> Option<SocketAddr> {
        match component {
            Component::Rtp => Some(self.rtp),
            Component::Rtcp => self.rtcp,
        }
    }
}

/// The source a learned side took on a component since a statement last
/// changed its addresses or its source, and the end of the window in which
/// a source at the stated address of that component still takes its place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Taken {
    pub(crate) source: SocketAddr,
    pub(crate) window_ends: Duration,
}

/// One side of a session.
#[derive(Debug, Clone)]
pub(crate) struct SideState {
    pub(crate) pair_index: u16,
    pub(crate) ports: PortPair,
    pub(crate) stated: Option<FarAddress>,
    pub(crate) taken_rtp: Option<Taken>,
    pub(crate) taken_rtcp: Option<Taken>,
    pub(crate) counters: SideCounters,
}

impl SideState {
    pub(crate) fn new(pair_index: u16, ports: PortPair) -> Self {
        Self {
            pair_index,
            ports,
            stated: None,
            taken_rtp: None,
            taken_rtcp: None,
            counters: SideCounters::default(),
        }
    }

    /// Where a datagram for this side's far party goes on `component`: the
    /// source a learned side took on that component, else the stated
    /// address of it. With none, it has no destination; RTP toward a party
    /// whose stated direction receives nothing is withheld.
    pub(crate) fn destination(&self, component: Component) -> Result<SocketAddr, DropReason> {
        let far = self.stated.ok_or(DropReason::NoDestination)?;
        let to = self.far_of(component).ok_or(DropReason::NoDestination)?;
        match component {
            Component::Rtp if !far.direction.receives() => Err(DropReason::Withheld),
            Component::Rtp | Component::Rtcp => Ok(to),
        }
    }

    pub(crate) fn report(&self) -> SideReport {
        let learned = Learned {
            rtp: self.taken_rtp.map(|t| t.source),
            rtcp: self.taken_rtcp.map(|t| t.source),
        };
        SideReport { ports: self.ports, stated: self.stated, learned, counters: self.counters }
    }
}

/// The sources a learned side took since a statement last changed its
/// addresses or its source, each component's; `None`: none taken yet, or a
/// side whose source is stated.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Learned {
    pub rtp: Option<SocketAddr>,
    pub rtcp: Option<SocketAddr>,
}

/// A session: its sides, the instant of its last activity and its place in
/// the deadline index.
#[derive(Debug, Clone)]
pub(crate) struct Session {
    pub(crate) a: Option<SideState>,
    pub(crate) b: Option<SideState>,
    /// The session's creation, then the latest instant of a datagram, RTP or
    /// RTCP, the relay forwarded between its sides; it never goes back.
    pub(crate) last_activity: Duration,
    /// The deadline the index holds for this session; `None` once its notice
    /// is raised.
    pub(crate) armed: Option<Duration>,
}

impl Session {
    pub(crate) fn new(now: Duration, armed: Duration) -> Self {
        Self { a: None, b: None, last_activity: now, armed: Some(armed) }
    }

    pub(crate) fn side(&self, side: Side) -> Option<&SideState> {
        match side {
            Side::A => self.a.as_ref(),
            Side::B => self.b.as_ref(),
        }
    }

    pub(crate) fn side_slot(&mut self, side: Side) -> &mut Option<SideState> {
        match side {
            Side::A => &mut self.a,
            Side::B => &mut self.b,
        }
    }

    pub(crate) fn report(&self) -> SessionReport {
        SessionReport {
            a: self.a.as_ref().map(SideState::report),
            b: self.b.as_ref().map(SideState::report),
            last_activity: self.last_activity,
            notified: self.armed.is_none(),
        }
    }
}

/// What a side is at a query or a release.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SideReport {
    pub ports: PortPair,
    pub stated: Option<FarAddress>,
    pub learned: Learned,
    pub counters: SideCounters,
}

/// What a session is at a query or a release: each allocated side, the
/// instant of its last activity, and whether its inactivity notice was
/// raised.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionReport {
    pub a: Option<SideReport>,
    pub b: Option<SideReport>,
    pub last_activity: Duration,
    pub notified: bool,
}

impl SessionReport {
    /// The report of `side`, when it is allocated.
    pub fn side(&self, side: Side) -> Option<&SideReport> {
        match side {
            Side::A => self.a.as_ref(),
            Side::B => self.b.as_ref(),
        }
    }
}
