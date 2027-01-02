//! An interface of a relay: a name, an IP and the port range the relay hands
//! out there.

use std::net::IpAddr;

use crate::config::ConfigError;
use crate::ids::PortPair;

/// A validated interface. Its range holds `pairs` pairs from `first_port`: pair
/// `i` is `(first_port + 2i, first_port + 2i + 1)`, every one of them inside the
/// port space.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interface {
    name: String,
    ip: IpAddr,
    first_port: u16,
    pairs: u16,
}

impl Interface {
    /// The interface `name`, its ports on `ip`, over a range of `pairs` pairs
    /// from the even `first_port`.
    pub fn new(
        name: impl Into<String>,
        ip: IpAddr,
        first_port: u16,
        pairs: u16,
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
        let interface = Self { name: name.into(), ip, first_port, pairs };
        match interface.last_port() {
            Some(_) => Ok(interface),
            None => Err(ConfigError::PastPortSpace { first_port, pairs }),
        }
    }

    /// The name a side is asked on it by.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The IP its ports are on.
    pub fn ip(&self) -> IpAddr {
        self.ip
    }

    /// The even port of the range's first pair.
    pub fn first_port(&self) -> u16 {
        self.first_port
    }

    /// How many pairs the range holds.
    pub fn pairs(&self) -> u16 {
        self.pairs
    }

    /// Whether a port of `other` is one of this interface's: on one IP, in any
    /// spelling of it, and in both ranges.
    pub(crate) fn shares_a_port(&self, other: &Self) -> bool {
        self.ip.to_canonical() == other.ip.to_canonical()
            && Some(self.first_port) <= other.last_port()
            && Some(other.first_port) <= self.last_port()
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
