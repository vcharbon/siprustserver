//! The relay and its commands: allocate a side, state a side's far address,
//! release a session, query.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use crate::answers::{AllocateError, ExpectFarError, FarChange, Release};
use crate::config::RelayConfig;
use crate::counters::RelayCounters;
use crate::ids::{PortPair, SessionId, Side};
use crate::ports::PortPool;
use crate::session::{FarAddress, Session, SessionReport, SideState};

/// A media relay's whole state. Every instant it is given is a [`Duration`]
/// since one origin its owner keeps. The instants of its commands and polls
/// never go back; a datagram's is the instant it was read, which may be older
/// than one given before. A datagram forwarded before a poll is activity at
/// its instant for that poll, an instant equal to the poll's included; one
/// given after the poll that raised its session's notice is forwarded, and
/// the notice stands.
///
/// Invariants: a pair index is in `owners` exactly when a side of a session in
/// `sessions` holds it, and is then not free in `pool`; a session is in
/// `deadlines` exactly once while its `armed` is `Some`, at that instant.
#[derive(Debug, Clone)]
pub struct Relay {
    pub(crate) config: RelayConfig,
    pub(crate) pool: PortPool,
    pub(crate) owners: BTreeMap<u16, (SessionId, Side)>,
    pub(crate) sessions: BTreeMap<SessionId, Session>,
    pub(crate) deadlines: BTreeSet<(Duration, SessionId)>,
    pub(crate) counters: RelayCounters,
}

impl Relay {
    /// An empty relay over `config`'s range.
    pub fn new(config: RelayConfig) -> Self {
        Self {
            pool: PortPool::new(config.pairs()),
            config,
            owners: BTreeMap::new(),
            sessions: BTreeMap::new(),
            deadlines: BTreeSet::new(),
            counters: RelayCounters::default(),
        }
    }

    /// The configuration the relay was built with.
    pub fn config(&self) -> &RelayConfig {
        &self.config
    }

    /// The pair [`allocate`](Self::allocate) gives the next new side; `None`
    /// when every pair is held. An owner that binds a side's ports before it
    /// allocates the side binds these.
    pub fn next_pair(&self) -> Option<PortPair> {
        self.pool.peek().and_then(|index| self.config.pair_ports(index))
    }

    /// Move the pair [`next_pair`](Self::next_pair) names behind every other
    /// free pair, as if it were released now, and answer it; `None`, changing
    /// nothing, when every pair is held. An owner that cannot bind that pair
    /// sets it aside and tries the next one.
    pub fn set_aside_next(&mut self) -> Option<PortPair> {
        self.pool.set_aside().and_then(|index| self.config.pair_ports(index))
    }

    /// The ports `side` of `session` holds, when it is allocated.
    pub fn ports_of(&self, session: SessionId, side: Side) -> Option<PortPair> {
        self.sessions.get(&session).and_then(|s| s.side(side)).map(|s| s.ports)
    }

    /// Allocate `side` of `session`: the pair [`next_pair`](Self::next_pair)
    /// names (the lowest pair never handed out, else the pair released
    /// longest ago), the session created at `now` when this is its first side. A side already
    /// allocated answers its own pair again and changes nothing.
    pub fn allocate(
        &mut self,
        session: SessionId,
        side: Side,
        now: Duration,
    ) -> Result<PortPair, AllocateError> {
        if let Some(ports) = self.ports_of(session, side) {
            return Ok(ports);
        }
        let index = self.pool.take().ok_or(AllocateError::Exhausted)?;
        let Some(ports) = self.config.pair_ports(index) else {
            self.pool.give(index);
            return Err(AllocateError::Exhausted);
        };
        let inactivity = self.config.inactivity();
        let deadlines = &mut self.deadlines;
        let entry = self.sessions.entry(session).or_insert_with(|| {
            let armed = now.saturating_add(inactivity);
            deadlines.insert((armed, session));
            Session::new(now, armed)
        });
        *entry.side_slot(side) = Some(SideState::new(index, ports));
        self.owners.insert(index, (session, side));
        Ok(ports)
    }

    /// State the far address of `side` of `session`: the only source its
    /// ports hear, and where the other side's datagrams go, RTP only while
    /// its direction receives. A learned side keeps the sources it took
    /// when the statement keeps its RTP address, its RTCP address and its
    /// source, and takes them anew otherwise (`source`). It takes effect at
    /// the next datagram; the address it replaces, and a source forgotten,
    /// are foreign sources from then on.
    ///
    /// An address on one of the relay's own IPs, whatever its port, or on
    /// port 0 is refused, the RTP address checked before the RTCP one; a
    /// refused statement changes nothing.
    pub fn expect_far(
        &mut self,
        session: SessionId,
        side: Side,
        far: FarAddress,
    ) -> Result<FarChange, ExpectFarError> {
        let state = self
            .sessions
            .get_mut(&session)
            .and_then(|s| s.side_slot(side).as_mut())
            .ok_or(ExpectFarError::NotHeld(session))?;
        for address in [Some(far.rtp), far.rtcp].into_iter().flatten() {
            if self.config.is_own_ip(address.ip()) {
                return Err(ExpectFarError::OwnAddress(address));
            }
            if address.port() == 0 {
                return Err(ExpectFarError::PortZero(address));
            }
        }
        if state.stated == Some(far) {
            return Ok(FarChange::Unchanged);
        }
        state.state_far(far);
        Ok(FarChange::Changed)
    }

    /// Release `session`: its pairs are free, behind every pair free before
    /// them, and a datagram to them is dropped as
    /// [`UnknownPort`](crate::DropReason::UnknownPort). A session
    /// the relay does not hold answers [`Release::NotHeld`].
    pub fn release(&mut self, session: SessionId) -> Release {
        let Some(released) = self.sessions.remove(&session) else {
            return Release::NotHeld;
        };
        for state in [released.a.as_ref(), released.b.as_ref()].into_iter().flatten() {
            self.owners.remove(&state.pair_index);
            self.pool.give(state.pair_index);
        }
        if let Some(armed) = released.armed {
            self.deadlines.remove(&(armed, session));
        }
        Release::Released(Box::new(released.report()))
    }

    /// What `session` is now, when the relay holds it.
    pub fn query(&self, session: SessionId) -> Option<SessionReport> {
        self.sessions.get(&session).map(Session::report)
    }

    /// The relay's own counters.
    pub fn counters(&self) -> RelayCounters {
        RelayCounters {
            sessions: self.sessions.len(),
            free_pairs: self.pool.free(),
            ..self.counters
        }
    }
}
