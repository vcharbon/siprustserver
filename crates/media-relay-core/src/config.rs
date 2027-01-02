//! What a relay is built with: the interfaces its ports are on, the other IPs
//! it is reached at, and its inactivity time. An invalid set is refused when the
//! configuration is built.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::Duration;

use crate::ids::InterfaceId;
use crate::interface::Interface;

/// A validated relay configuration. It has one interface at least, no two of one
/// name nor with a port in common. `own` holds the IP of each and every other IP
/// stated as the relay's, each in its canonical form
/// ([`IpAddr::to_canonical`]); one of them at least is not unspecified, and an
/// interface on the unspecified IP is the only one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayConfig {
    first: Interface,
    others: Vec<Interface>,
    own: BTreeSet<IpAddr>,
    inactivity: Duration,
}

/// Why a configuration is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    #[error("the first port {0} is not even: a pair starts on an even port (RFC 3550 §11)")]
    OddFirstPort(u16),
    #[error("the first port is 0, which no datagram can be sent to")]
    ZeroFirstPort,
    #[error("the range holds no pair")]
    NoPairs,
    #[error("{pairs} pairs from port {first_port} run past port 65535")]
    PastPortSpace { first_port: u16, pairs: u16 },
    #[error("the inactivity time is zero")]
    ZeroInactivity,
    /// The relay could not tell its own datagrams, sent back to it, from a
    /// party's.
    #[error(
        "the ports are on the unspecified IP {0}, and no IP the relay is reached at is stated"
    )]
    NoOwnIp(IpAddr),
    #[error("no interface, or more than {}", u16::MAX)]
    InterfaceCount,
    #[error("two interfaces are named {0:?}")]
    NamedTwice(String),
    #[error("interfaces {0:?} and {1:?} have a port in common on one IP")]
    PortsShared(String, String),
    /// Its ports would be on the IP of every other interface, and its grants
    /// name no address.
    #[error("interface {0:?} is on the unspecified IP")]
    UnspecifiedInterface(String),
}

impl RelayConfig {
    /// A relay of one interface, its name empty, whose ports are on `ip`, over a
    /// range of `pairs` pairs from the even `first_port`, with the time without a
    /// forwarded datagram after which a session raises its inactivity notice. On
    /// the unspecified IP it is refused: [`reached_at`](Self::reached_at) states
    /// the relay's own.
    pub fn new(
        ip: IpAddr,
        first_port: u16,
        pairs: u16,
        inactivity: Duration,
    ) -> Result<Self, ConfigError> {
        Self::reached_at([], ip, first_port, pairs, inactivity)
    }

    /// [`new`](Self::new), `own` being the relay's own IPs besides `ip`:
    /// every address of the host its ports are reached at when `ip` is the
    /// unspecified one, the host's loopback addresses apart, which are then
    /// its own unstated.
    pub fn reached_at(
        own: impl IntoIterator<Item = IpAddr>,
        ip: IpAddr,
        first_port: u16,
        pairs: u16,
        inactivity: Duration,
    ) -> Result<Self, ConfigError> {
        let only = Interface::new("", ip, first_port, pairs)?;
        let own = own.into_iter().collect();
        Self { first: only, others: Vec::new(), own, inactivity }.checked()
    }

    /// A relay of `interfaces`, a side asked on none being on the first. An IP
    /// of any is the relay's own on all.
    pub fn on(
        interfaces: impl IntoIterator<Item = Interface>,
        inactivity: Duration,
    ) -> Result<Self, ConfigError> {
        let mut interfaces = interfaces.into_iter();
        let first = interfaces.next().ok_or(ConfigError::InterfaceCount)?;
        let others: Vec<Interface> = interfaces.collect();
        if u16::try_from(others.len()).is_err() {
            return Err(ConfigError::InterfaceCount);
        }
        let config = Self { first, others, own: BTreeSet::new(), inactivity };
        for (place, interface) in config.interfaces().enumerate() {
            let name = || interface.name().to_owned();
            if interface.ip().to_canonical().is_unspecified() {
                return Err(ConfigError::UnspecifiedInterface(name()));
            }
            for before in config.interfaces().take(place) {
                if before.name() == interface.name() {
                    return Err(ConfigError::NamedTwice(name()));
                }
                if before.shares_a_port(interface) {
                    return Err(ConfigError::PortsShared(before.name().to_owned(), name()));
                }
            }
        }
        config.checked()
    }

    fn checked(mut self) -> Result<Self, ConfigError> {
        if self.inactivity.is_zero() {
            return Err(ConfigError::ZeroInactivity);
        }
        let on: Vec<IpAddr> = self.interfaces().map(Interface::ip).collect();
        self.own = self.own.into_iter().chain(on).map(|own| own.to_canonical()).collect();
        if self.own.iter().all(IpAddr::is_unspecified) {
            return Err(ConfigError::NoOwnIp(self.first.ip()));
        }
        Ok(self)
    }

    /// The configuration with `ip` added to the relay's own IPs: one it is
    /// reached at besides those its ports are on, such as the address a
    /// translator in front of it gives it.
    #[must_use]
    pub fn with_own_ip(mut self, ip: IpAddr) -> Self {
        self.own.insert(ip.to_canonical());
        self
    }

    /// The IP of the first interface.
    pub fn ip(&self) -> IpAddr {
        self.first.ip()
    }

    /// The interfaces, in the order stated.
    pub fn interfaces(&self) -> impl Iterator<Item = &Interface> {
        std::iter::once(&self.first).chain(&self.others)
    }

    /// The interface `id` of this configuration, another's being the first.
    pub fn interface(&self, id: InterfaceId) -> &Interface {
        self.interfaces().nth(id.index()).unwrap_or(&self.first)
    }

    /// The interface named `name`.
    pub fn interface_named(&self, name: &str) -> Option<InterfaceId> {
        let named = |interface: &Interface| interface.name() == name;
        let index = self.interfaces().position(named)?;
        u16::try_from(index).ok().map(InterfaceId)
    }

    /// Whether `ip`, in any spelling of it, is one of the relay's own IPs.
    pub fn is_own_ip(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        let on_every_ip = self.first.ip().to_canonical().is_unspecified();
        self.own.contains(&ip) || (on_every_ip && ip.is_loopback())
    }

    /// How many pairs the ranges hold together: the most sessions the relay can.
    pub fn pairs(&self) -> usize {
        self.interfaces().fold(0, |pairs, on| pairs.saturating_add(usize::from(on.pairs())))
    }

    /// The time without a forwarded datagram after which a session raises
    /// its notice.
    pub fn inactivity(&self) -> Duration {
        self.inactivity
    }
}
