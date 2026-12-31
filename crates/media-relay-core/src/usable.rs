//! The addresses a relay hears from and sends to, stated or learned. One of
//! its own would send its datagrams back into it, the unspecified one is on
//! many hosts its sender itself, a multicast or broadcast one is no single
//! party, and nothing is sent to port 0. A subnet's own broadcast address
//! looks as any other: the relay knows no prefix, and does not refuse it.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use crate::answers::ExpectFarError;
use crate::config::RelayConfig;

impl RelayConfig {
    /// Whether `address`, in any spelling of its IP, may be a side's far
    /// party.
    pub(crate) fn usable(&self, address: SocketAddr) -> Result<(), ExpectFarError> {
        if !names_one_host(address.ip().to_canonical()) {
            return Err(ExpectFarError::NotOneHost(address));
        }
        if self.is_own_ip(address.ip()) {
            return Err(ExpectFarError::OwnAddress(address));
        }
        if address.port() == 0 {
            return Err(ExpectFarError::PortZero(address));
        }
        Ok(())
    }
}

fn names_one_host(ip: IpAddr) -> bool {
    !ip.is_unspecified() && !ip.is_multicast() && ip != IpAddr::V4(Ipv4Addr::BROADCAST)
}
