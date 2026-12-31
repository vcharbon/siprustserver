//! The directory: which session holds which port pairs of the range, and the
//! pair the next side takes. It knows no far address and sees no datagram.

use std::collections::BTreeMap;

use crate::answers::AllocateError;
use crate::config::RelayConfig;
use crate::ids::{PortPair, SessionId, Side};
use crate::ports::PortPool;

/// The pair indices a session's sides hold.
#[derive(Debug, Clone, Copy, Default)]
struct Pairs {
    a: Option<u16>,
    b: Option<u16>,
}

impl Pairs {
    fn of(&self, side: Side) -> Option<u16> {
        match side {
            Side::A => self.a,
            Side::B => self.b,
        }
    }

    fn slot(&mut self, side: Side) -> &mut Option<u16> {
        match side {
            Side::A => &mut self.a,
            Side::B => &mut self.b,
        }
    }
}

/// The sessions a relay holds and their port pairs. Invariant: a pair index
/// is held by one side of one session, or free in the pool, never both.
#[derive(Debug, Clone)]
pub struct Directory {
    config: RelayConfig,
    pool: PortPool,
    held: BTreeMap<SessionId, Pairs>,
}

impl Directory {
    /// An empty directory over `config`'s range.
    pub fn new(config: RelayConfig) -> Self {
        Self { pool: PortPool::new(config.pairs()), config, held: BTreeMap::new() }
    }

    /// The configuration the directory was built with.
    pub fn config(&self) -> &RelayConfig {
        &self.config
    }

    /// The pair [`allocate`](Self::allocate) gives the next new side; `None`
    /// when every pair is held. A relay that binds a side's ports before it
    /// allocates the side binds these.
    pub fn next_pair(&self) -> Option<PortPair> {
        self.pool.peek().and_then(|index| self.config.pair_ports(index))
    }

    /// Move the pair [`next_pair`](Self::next_pair) names behind every other
    /// free pair, as if it were released now, and answer it; `None`, changing
    /// nothing, when every pair is held. A relay that cannot bind that pair
    /// sets it aside and tries the next one.
    pub fn set_aside_next(&mut self) -> Option<PortPair> {
        self.pool.set_aside().and_then(|index| self.config.pair_ports(index))
    }

    /// The ports `side` of `session` holds, when it is allocated.
    pub fn ports_of(&self, session: SessionId, side: Side) -> Option<PortPair> {
        let index = self.held.get(&session)?.of(side)?;
        self.config.pair_ports(index)
    }

    /// Allocate `side` of `session`: the pair [`next_pair`](Self::next_pair)
    /// names (the lowest pair never handed out, else the pair released
    /// longest ago), the session held from its first side on. A side already
    /// allocated answers its own pair again and changes nothing.
    pub fn allocate(&mut self, session: SessionId, side: Side) -> Result<PortPair, AllocateError> {
        if let Some(ports) = self.ports_of(session, side) {
            return Ok(ports);
        }
        let index = self.pool.take().ok_or(AllocateError::Exhausted)?;
        let Some(ports) = self.config.pair_ports(index) else {
            self.pool.give(index);
            return Err(AllocateError::Exhausted);
        };
        *self.held.entry(session).or_default().slot(side) = Some(index);
        Ok(ports)
    }

    /// Release `session`: its pairs are free, behind every pair free before
    /// them. `false`, nothing changed, for a session not held.
    pub fn release(&mut self, session: SessionId) -> bool {
        let Some(released) = self.held.remove(&session) else {
            return false;
        };
        for index in [released.a, released.b].into_iter().flatten() {
            self.pool.give(index);
        }
        true
    }

    /// How many sessions are held.
    pub fn sessions(&self) -> usize {
        self.held.len()
    }

    /// How many pairs no session holds.
    pub fn free_pairs(&self) -> usize {
        self.pool.free()
    }
}
