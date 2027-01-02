//! The names of a relay session's parts: the session, its two sides, the two
//! components of a side's port pair, the pair itself, the interface it is of, and
//! a port's place among them.

/// A relay session, named by its controller. Every command on the session
/// carries it, so a command repeated with the same id is answered from the
/// same state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SessionId(pub u64);

/// One of the two sides of a relay session. A datagram that arrives on one
/// side leaves from the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Side {
    A,
    B,
}

impl Side {
    /// The side a datagram arriving on `self` leaves from.
    pub fn other(self) -> Side {
        match self {
            Side::A => Side::B,
            Side::B => Side::A,
        }
    }
}

/// The port of a pair a datagram uses: RTP on the even port, RTCP on the odd
/// one above it (RFC 3550 §11). The relay reads neither; the component only
/// says which port of the other side a datagram leaves from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Component {
    Rtp,
    Rtcp,
}

/// What a relay port is to its session: the relay that bound the port knows
/// it, and states it with each datagram the port receives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Place {
    pub session: SessionId,
    pub side: Side,
    pub component: Component,
}

/// A side's local ports: `rtp` even, `rtcp == rtp + 1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PortPair {
    pub rtp: u16,
    pub rtcp: u16,
}

/// An interface of a relay, by its place in the relay's configuration
/// ([`RelayConfig::interface`](crate::RelayConfig::interface)).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InterfaceId(pub(crate) u16);

impl InterfaceId {
    /// The first interface: that of a side asked on none.
    pub const FIRST: Self = Self(0);

    pub(crate) fn index(self) -> usize {
        usize::from(self.0)
    }
}

/// A side's local ports, on the interface they are of. Two interfaces may hold
/// the same numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LocalPorts {
    pub interface: InterfaceId,
    pub pair: PortPair,
}

impl LocalPorts {
    /// The port of `component`.
    pub fn port(self, component: Component) -> LocalPort {
        LocalPort { interface: self.interface, port: self.pair.port(component) }
    }
}

/// One of the relay's ports: a number names none without its interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LocalPort {
    pub interface: InterfaceId,
    pub port: u16,
}

impl PortPair {
    /// This pair, of `interface`.
    pub fn on(self, interface: InterfaceId) -> LocalPorts {
        LocalPorts { interface, pair: self }
    }

    /// The port of `component`.
    pub fn port(self, component: Component) -> u16 {
        match component {
            Component::Rtp => self.rtp,
            Component::Rtcp => self.rtcp,
        }
    }
}
