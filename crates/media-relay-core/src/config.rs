//! What a relay is built with: the IP its ports are on and the other IPs it
//! is reached at, its port range, as pairs, and its inactivity time. An
//! invalid set is refused when the configuration is built.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::Duration;

use crate::ids::PortPair;

/// A validated relay configuration. The range holds `pairs` pairs from
/// `first_port`: pair `i` is `(first_port + 2i, first_port + 2i + 1)`, every
/// one of them inside the port space. `own` holds `ip` and every other IP
/// stated as the relay's, each in its canonical form
/// ([`IpAddr::to_canonical`]); one of them at least is not unspecified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayConfig {
    ip: IpAddr,
    own: BTreeSet<IpAddr>,
    first_port: u16,
    pairs: u16,
    inactivity: Duration,
}

/// Why a configuration is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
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
}

impl RelayConfig {
    /// A relay whose ports are on `ip`, over a range of `pairs` pairs from the
    /// even `first_port`, with the time without a forwarded datagram after
    /// which a session raises its inactivity notice. On the unspecified IP it
    /// is refused: [`reached_at`](Self::reached_at) states the relay's own.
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
        if first_port == 0 {
            return Err(ConfigError::ZeroFirstPort);
        }
        if !first_port.is_multiple_of(2) {
            return Err(ConfigError::OddFirstPort(first_port));
        }
        if pairs == 0 {
            return Err(ConfigError::NoPairs);
        }
        if inactivity.is_zero() {
            return Err(ConfigError::ZeroInactivity);
        }
        let own: BTreeSet<IpAddr> =
            own.into_iter().chain([ip]).map(|own| own.to_canonical()).collect();
        if own.iter().all(IpAddr::is_unspecified) {
            return Err(ConfigError::NoOwnIp(ip));
        }
        let config = Self { ip, own, first_port, pairs, inactivity };
        match config.last_port() {
            Some(_) => Ok(config),
            None => Err(ConfigError::PastPortSpace { first_port, pairs }),
        }
    }

    /// The configuration with `ip` added to the relay's own IPs: one it is
    /// reached at besides the one its ports are on, such as the address a
    /// translator in front of it gives it.
    #[must_use]
    pub fn with_own_ip(mut self, ip: IpAddr) -> Self {
        self.own.insert(ip.to_canonical());
        self
    }

    /// The IP the relay's ports are on.
    pub fn ip(&self) -> IpAddr {
        self.ip
    }

    /// Whether `ip`, in any spelling of it, is one of the relay's own IPs.
    pub fn is_own_ip(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        let on_every_ip = self.ip.to_canonical().is_unspecified();
        self.own.contains(&ip) || (on_every_ip && ip.is_loopback())
    }

    /// The even port of the range's first pair.
    pub fn first_port(&self) -> u16 {
        self.first_port
    }

    /// How many pairs the range holds.
    pub fn pairs(&self) -> u16 {
        self.pairs
    }

    /// The time without a forwarded datagram after which a session raises
    /// its notice.
    pub fn inactivity(&self) -> Duration {
        self.inactivity
    }

    /// The odd port of the range's last pair; `None` past the port space, or
    /// for a range of no pair.
    fn last_port(&self) -> Option<u16> {
        let span = self.pairs.checked_mul(2)?;
        self.first_port.checked_add(span.checked_sub(1)?)
    }

    /// The ports of pair `index`; `None` for an index outside the range.
    pub(crate) fn pair_ports(&self, index: u16) -> Option<PortPair> {
        if index >= self.pairs {
            return None;
        }
        let rtp = index.checked_mul(2).and_then(|offset| self.first_port.checked_add(offset))?;
        let rtcp = rtp.checked_add(1)?;
        Some(PortPair { rtp, rtcp })
    }
}
