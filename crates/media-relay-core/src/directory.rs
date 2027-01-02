//! The directory: which session holds which port pairs of each interface, and the
//! pair the next side there takes. It knows no far address and sees no datagram.

use std::collections::BTreeMap;

use crate::answers::AllocateError;
use crate::config::RelayConfig;
use crate::ids::{InterfaceId, LocalPorts, PortPair, SessionId, Side};
use crate::interface::Interface;
use crate::ports::PortPool;

/// A pair held: its interface and its index there.
type Taken = (InterfaceId, u16);

/// The pairs a session's sides hold.
#[derive(Debug, Clone, Copy, Default)]
struct Pairs {
    a: Option<Taken>,
    b: Option<Taken>,
}

impl Pairs {
    fn of(&self, side: Side) -> Option<Taken> {
        match side {
            Side::A => self.a,
            Side::B => self.b,
        }
    }

    fn slot(&mut self, side: Side) -> &mut Option<Taken> {
        match side {
            Side::A => &mut self.a,
            Side::B => &mut self.b,
        }
    }
}

/// The sessions a relay holds and their port pairs. Invariant: a pair of an
/// interface is held by one side of one session, or free in that interface's pool,
/// never both.
#[derive(Debug, Clone)]
pub struct Directory {
    config: RelayConfig,
    /// One an interface, in the configuration's order.
    pools: Vec<PortPool>,
    held: BTreeMap<SessionId, Pairs>,
}

impl Directory {
    /// An empty directory over `config`'s ranges.
    pub fn new(config: RelayConfig) -> Self {
        let pools = config.interfaces().map(|on| PortPool::new(on.pairs())).collect();
        Self { pools, config, held: BTreeMap::new() }
    }

    /// The configuration the directory was built with.
    pub fn config(&self) -> &RelayConfig {
        &self.config
    }

    fn pool(&mut self, interface: InterfaceId) -> Option<&mut PortPool> {
        self.pools.get_mut(interface.index())
    }

    /// The pair [`allocate`](Self::allocate) gives the next new side on
    /// `interface`; `None` when every pair there is held. A relay that binds a
    /// side's ports before it allocates the side binds these.
    pub fn next_pair(&self, interface: InterfaceId) -> Option<PortPair> {
        let index = self.pools.get(interface.index())?.peek()?;
        self.config.interface(interface).pair_ports(index)
    }

    /// Move the pair [`next_pair`](Self::next_pair) names behind every other
    /// free pair of `interface`, as if it were released now, and answer it;
    /// `None`, changing nothing, when every pair there is held. A relay that
    /// cannot bind that pair sets it aside and tries the next one.
    pub fn set_aside_next(&mut self, interface: InterfaceId) -> Option<PortPair> {
        let index = self.pool(interface)?.set_aside()?;
        self.config.interface(interface).pair_ports(index)
    }

    /// The ports `side` of `session` holds, when it is allocated.
    pub fn ports_of(&self, session: SessionId, side: Side) -> Option<LocalPorts> {
        let (interface, index) = self.held.get(&session)?.of(side)?;
        Some(self.config.interface(interface).pair_ports(index)?.on(interface))
    }

    /// Allocate `side` of `session` on `interface`: the pair
    /// [`next_pair`](Self::next_pair) names (the lowest pair never handed out,
    /// else the pair released longest ago), the session held from its first side
    /// on. A side already allocated answers its own pair again, whatever its
    /// interface, and changes nothing.
    pub fn allocate(
        &mut self,
        session: SessionId,
        side: Side,
        interface: InterfaceId,
    ) -> Result<LocalPorts, AllocateError> {
        if let Some(ports) = self.ports_of(session, side) {
            return Ok(ports);
        }
        let pool = self.pool(interface).ok_or(AllocateError::Exhausted)?;
        let index = pool.take().ok_or(AllocateError::Exhausted)?;
        let Some(pair) = self.config.interface(interface).pair_ports(index) else {
            self.give((interface, index));
            return Err(AllocateError::Exhausted);
        };
        *self.held.entry(session).or_default().slot(side) = Some((interface, index));
        Ok(pair.on(interface))
    }

    fn give(&mut self, (interface, index): Taken) {
        if let Some(pool) = self.pool(interface) {
            pool.give(index);
        }
    }

    /// Release `session`: its pairs are free, each behind every pair of its
    /// interface free before them. `false`, nothing changed, for a session not
    /// held.
    pub fn release(&mut self, session: SessionId) -> bool {
        let Some(released) = self.held.remove(&session) else {
            return false;
        };
        for taken in [released.a, released.b].into_iter().flatten() {
            self.give(taken);
        }
        true
    }

    /// How many sessions are held.
    pub fn sessions(&self) -> usize {
        self.held.len()
    }

    /// Each interface, in the configuration's order, and how many of its pairs no
    /// session holds.
    pub fn free(&self) -> impl Iterator<Item = (&Interface, usize)> {
        self.config.interfaces().zip(self.pools.iter().map(PortPool::free))
    }

    /// How many pairs of `interface` no session holds.
    pub fn free_pairs_on(&self, interface: InterfaceId) -> usize {
        self.pools.get(interface.index()).map_or(0, PortPool::free)
    }

    /// How many pairs no session holds.
    pub fn free_pairs(&self) -> usize {
        self.pools.iter().fold(0, |free, pool| free.saturating_add(pool.free()))
    }
}
