//! A relay session's state: its two sides, each with its ports, the far
//! address its controller states, its counters and its statistics; and the session's last
//! activity.

use std::net::SocketAddr;
use std::time::Duration;

use crate::answers::DropReason;
use crate::counters::SideCounters;
use crate::direction::Direction;
use crate::facing::Facing;
use crate::ids::{Component, LocalPorts, Side};
use crate::security::Security;
use crate::source::{Held, Window};
use crate::statistics::SideStatistics;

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
    /// The source the side holds from the datagrams it hears, each
    /// component apart, by the learning window's rule (`source`).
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

    /// Whether it closes its side: at the unspecified address, with nothing
    /// to hear there and nothing to send.
    pub(crate) fn closes(&self) -> bool {
        self.rtp.ip().to_canonical().is_unspecified()
            && self.rtcp.is_none()
            && self.direction == Direction::Inactive
            && self.source == Source::Stated
    }

    /// The address of `component`.
    pub(crate) fn of(&self, component: Component) -> Option<SocketAddr> {
        match component {
            Component::Rtp => Some(self.rtp),
            Component::Rtcp => self.rtcp,
        }
    }
}

/// One side of a session. `held_rtp`, `held_rtcp` and `window` are a
/// learned side's (`source`); `window` is set at the side's first statement.
#[derive(Debug)]
pub(crate) struct SideState {
    pub(crate) ports: LocalPorts,
    pub(crate) stated: Option<FarAddress>,
    pub(crate) facing: Facing,
    pub(crate) held_rtp: Option<Held>,
    pub(crate) held_rtcp: Option<Held>,
    pub(crate) window: Window,
    pub(crate) counters: SideCounters,
    pub(crate) statistics: Box<SideStatistics>,
}

impl SideState {
    pub(crate) fn new(ports: LocalPorts) -> Self {
        Self {
            ports,
            stated: None,
            facing: Facing::default(),
            held_rtp: None,
            held_rtcp: None,
            window: Window::default(),
            counters: SideCounters::default(),
            statistics: Box::default(),
        }
    }

    /// Where a datagram for this side's far party goes on `component`: the
    /// source a learned side holds on that component, else the stated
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
            rtp: self.held_rtp.map(|h| h.source),
            rtcp: self.held_rtcp.map(|h| h.source),
        };
        SideReport {
            ports: self.ports,
            stated: self.stated,
            learned,
            counters: self.counters,
            statistics: *self.statistics,
            overflowed: None,
        }
    }
}

/// The source a learned side holds on each component (`source`); `None`:
/// none held yet, or a side whose source is stated.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Learned {
    pub rtp: Option<SocketAddr>,
    pub rtcp: Option<SocketAddr>,
}

/// A session: its sides, the instant of its last activity, whether its
/// inactivity notice is raised, and the keys of its sides once one was
/// secured.
#[derive(Debug)]
pub(crate) struct Session {
    pub(crate) a: Option<SideState>,
    pub(crate) b: Option<SideState>,
    /// The session's creation, then the latest instant of a datagram, RTP or
    /// RTCP, the relay forwarded between its sides, sealed toward a secured
    /// one; it never goes back.
    pub(crate) last_activity: Duration,
    /// When its last inactivity notice was raised.
    pub(crate) notified_at: Option<Duration>,
    pub(crate) security: Option<Box<Security>>,
}

impl Session {
    pub(crate) fn new(now: Duration) -> Self {
        Self { a: None, b: None, last_activity: now, notified_at: None, security: None }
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
            notified: self.notified_at.is_some(),
        }
    }
}

/// What a side is at a query or a release.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SideReport {
    pub ports: LocalPorts,
    pub stated: Option<FarAddress>,
    pub learned: Learned,
    pub counters: SideCounters,
    pub statistics: SideStatistics,
    /// The datagrams its ports had no room for, stated at a release by the relay
    /// that owns them, never by this crate.
    pub overflowed: Option<u64>,
}

/// What a session is at a query or a release: each allocated side, the
/// instant of its last activity, and whether it ever raised an inactivity
/// notice.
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
