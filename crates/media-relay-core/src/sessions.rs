//! The media state of the sessions one media owner holds, and what a
//! controller does to it: open a side, state its far address, close the
//! session, read it.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use crate::answers::{ExpectFarError, FarChange, Release};
use crate::config::RelayConfig;
use crate::counters::SideCounters;
use crate::ids::{Component, LocalPorts, SessionId, Side};
use crate::inactivity::Deadlines;
use crate::session::{FarAddress, Session, SessionReport, SideState};

/// Add what the sides of `session` counted to those of their interfaces.
fn count(session: &Session, interfaces: &mut [SideCounters]) {
    for side in [&session.a, &session.b].into_iter().flatten() {
        if let Some(interface) = interfaces.get_mut(side.ports.interface.index()) {
            interface.absorb(&side.counters);
        }
    }
}

/// The media state of a set of sessions, each decided by itself. Every
/// instant it is given is a [`Duration`] since one origin its owner keeps.
/// The instants of its commands and polls never go back; a datagram's is the
/// instant it arrived, which may be older than one given before. A datagram
/// forwarded before a poll is activity at its instant for that poll, an
/// instant equal to the poll's included; one given after the poll that
/// raised its session's notice is forwarded, and the notice stands.
///
/// Every call but [`due`](Self::due) and [`next_deadline`](Self::next_deadline)
/// touches one session's state: an owner that sees one of them unwind drops
/// that session with [`forget`](Self::forget) and goes on with the others.
///
/// It is not `Clone`: a copy would seal a second time under the keys it holds.
#[derive(Debug)]
pub struct MediaSessions {
    pub(crate) config: RelayConfig,
    pub(crate) sessions: BTreeMap<SessionId, Session>,
    pub(crate) deadlines: Deadlines,
    pub(crate) dropped_unknown_port: u64,
    /// The epochs given to secured sides so far (`security`).
    pub(crate) epochs: u64,
    /// What the sides of the sessions gone counted, by the index of their
    /// interface.
    gone: Vec<SideCounters>,
}

impl MediaSessions {
    /// No session, under `config`'s own IPs and inactivity time.
    pub fn new(config: RelayConfig) -> Self {
        Self {
            gone: config.interfaces().map(|_| SideCounters::default()).collect(),
            config,
            sessions: BTreeMap::new(),
            deadlines: Deadlines::default(),
            dropped_unknown_port: 0,
            epochs: 0,
        }
    }

    /// `side` of `session` holds `ports` from `now`, the session created then
    /// when this is its first side. A side already open keeps its ports.
    pub fn open_side(&mut self, session: SessionId, side: Side, ports: LocalPorts, now: Duration) {
        let deadlines = &mut self.deadlines;
        let deadline = now.saturating_add(self.config.inactivity());
        let held = self.sessions.entry(session).or_insert_with(|| {
            deadlines.arm(session, deadline);
            Session::new(now)
        });
        held.side_slot(side).get_or_insert_with(|| SideState::new(ports));
    }

    /// State the far address of `side` of `session` at `now`: the source
    /// its ports hear, the stated address or, on a learned side, the
    /// sources its window admits from `now` (`source`), and where the other
    /// side's datagrams go, RTP only while its direction receives. It takes
    /// effect at the next datagram.
    ///
    /// An address the relay does not send to (`usable`) is refused, the RTP
    /// address checked before the RTCP one, unless the statement closes the
    /// side: the unspecified address, `Inactive`, with no RTCP address and its
    /// source stated. A secured side takes here only the statement that closes
    /// it, and any other by [`expect_secured_far`](Self::expect_secured_far). A
    /// refused statement, and one of the far address already stated, changes
    /// nothing.
    pub fn expect_far(
        &mut self,
        session: SessionId,
        side: Side,
        far: FarAddress,
        now: Duration,
    ) -> Result<FarChange, ExpectFarError> {
        let held = self.sessions.get_mut(&session).ok_or(ExpectFarError::NotHeld(session))?;
        let secured = held.security.as_ref().is_some_and(|security| security.is_secured(side));
        let state = held.side_slot(side).as_mut().ok_or(ExpectFarError::NotHeld(session))?;
        if !far.closes() {
            if secured {
                return Err(ExpectFarError::SecuredSide(side));
            }
            for address in [Some(far.rtp), far.rtcp].into_iter().flatten() {
                self.config.usable(address)?;
            }
        }
        if state.stated == Some(far) {
            return Ok(FarChange::Unchanged);
        }
        state.facing.state(&far, false);
        state.state_far(far, now);
        Ok(FarChange::Changed)
    }

    /// Close `session` and answer its last report: a datagram to a port it
    /// held is dropped as [`UnknownPort`](crate::DropReason::UnknownPort)
    /// from now on.
    pub fn close(&mut self, session: SessionId) -> Release {
        let report = self.query(session);
        self.forget(session);
        report.map_or(Release::NotHeld, |report| Release::Released(Box::new(report)))
    }

    /// Drop `session` with nothing read of its state but its counters, kept for
    /// [`traffic`](Self::traffic).
    pub fn forget(&mut self, session: SessionId) {
        if let Some(gone) = self.sessions.remove(&session) {
            count(&gone, &mut self.gone);
        }
        self.deadlines.disarm(session);
    }

    /// What the sides on each interface counted, those of the sessions gone
    /// included, in the configuration's order: no count ever goes back. It reads
    /// every session held.
    pub fn traffic(&self) -> Vec<SideCounters> {
        let mut traffic = self.gone.clone();
        self.sessions.values().for_each(|held| count(held, &mut traffic));
        traffic
    }

    /// Whether `session` is held.
    pub fn holds(&self, session: SessionId) -> bool {
        self.sessions.contains_key(&session)
    }

    /// Where a datagram toward the far party of `side` of `session` goes now
    /// on `component`; `None` when none is sent to it.
    pub fn destination(
        &self,
        session: SessionId,
        side: Side,
        component: Component,
    ) -> Option<SocketAddr> {
        let session = self.sessions.get(&session)?;
        let state = match side {
            Side::A => session.a.as_ref(),
            Side::B => session.b.as_ref(),
        };
        state?.destination(component).ok()
    }

    /// Where the far party of `side` of `session` is on `component`, whatever
    /// its direction; `None` when the side is closed or not stated.
    pub fn far_party(
        &self,
        session: SessionId,
        side: Side,
        component: Component,
    ) -> Option<SocketAddr> {
        let session = self.sessions.get(&session)?;
        let state = match side {
            Side::A => session.a.as_ref(),
            Side::B => session.b.as_ref(),
        };
        let state = state.filter(|state| state.stated.is_some_and(|far| !far.closes()))?;
        state.far_of(component)
    }

    /// What `session` is now, when it is held.
    pub fn query(&self, session: SessionId) -> Option<SessionReport> {
        self.sessions.get(&session).map(Session::report)
    }

    /// The datagrams dropped as [`UnknownPort`](crate::DropReason::UnknownPort).
    pub fn dropped_unknown_port(&self) -> u64 {
        self.dropped_unknown_port
    }
}
