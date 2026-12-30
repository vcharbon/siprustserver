//! The `LAB_*` variables, one spelling for the proxy and the worker.
//!
//! - `LAB_OUTSIDE`: the outside addresses, comma-separated, each
//!   `home=name@ip:port/transport`: the worker's home there, the name its certificate is
//!   for, `tcp` or `tls`.
//! - `LAB_TLS_DIR`: the directory [`certificates`](crate::certificates) wrote. Required
//!   with an address over TLS.
//! - `LAB_PEERS`: the names peers prove over TLS, comma-separated (`alice,bob,charlie`).
//! - `LAB_LINKS_FROM`: the proxy's own node address its links leave from. Proxy only.
//! - `LAB_PROXIES`: the addresses the links of the proxies come from, comma-separated,
//!   each an address or a block (`172.20.0.0/17`). Worker only.
//! - `LAB_CALLEE`: the peer calls over TLS go to (`bob`). Worker only.
//! - `LAB_CALLEE_PORT_AFTER`: a call over TCP or TLS goes to its caller's own address, this
//!   many ports after its caller's; unset, to `B2BUA_DEST` as over UDP. Worker only.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use sip_message::Transport;

/// How a variable is looked up.
pub type Lookup<'a> = &'a dyn Fn(&str) -> Option<String>;

/// One outside address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outside {
    pub home: String,
    pub name: String,
    pub address: SocketAddr,
    pub transport: Transport,
}

impl Outside {
    pub fn is_secured(&self) -> bool {
        self.transport == Transport::Tls
    }

    /// The realm of the addresses over its transport: one door to a peer.
    pub fn realm(&self) -> String {
        format!("lab-{}", self.transport.to_string().to_ascii_lowercase())
    }
}

impl std::str::FromStr for Outside {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let wrong = || format!("LAB_OUTSIDE: {text:?} is no home=name@ip:port/transport");
        let (home, rest) = text.split_once('=').ok_or_else(wrong)?;
        let (name, rest) = rest.split_once('@').ok_or_else(wrong)?;
        let (address, transport) = rest.rsplit_once('/').ok_or_else(wrong)?;
        let transport = match transport {
            "tcp" => Transport::Tcp,
            "tls" => Transport::Tls,
            _ => return Err(wrong()),
        };
        let address = address.parse().map_err(|_| wrong())?;
        Ok(Self { home: home.to_string(), name: name.to_string(), address, transport })
    }
}

/// The addresses whose first `bits` bits are those of `base`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Block {
    base: IpAddr,
    bits: u32,
}

impl Block {
    pub fn holds(&self, ip: IpAddr) -> bool {
        match (self.base, ip) {
            (IpAddr::V4(base), IpAddr::V4(ip)) => {
                let past = u32::BITS.saturating_sub(self.bits);
                (base.to_bits() ^ ip.to_bits()).checked_shr(past).unwrap_or(0) == 0
            }
            (IpAddr::V6(base), IpAddr::V6(ip)) => {
                let past = u128::BITS.saturating_sub(self.bits);
                (base.to_bits() ^ ip.to_bits()).checked_shr(past).unwrap_or(0) == 0
            }
            _ => false,
        }
    }
}

impl std::str::FromStr for Block {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let wrong = || format!("LAB_PROXIES: {text:?} is no address and no block");
        let (base, bits) = text.split_once('/').map_or((text, None), |(ip, b)| (ip, Some(b)));
        let base: IpAddr = base.parse().map_err(|_| wrong())?;
        let most = if base.is_ipv4() { u32::BITS } else { u128::BITS };
        let bits = bits.map_or(Ok(most), |bits| bits.parse().map_err(|_| wrong()))?;
        if bits > most {
            return Err(wrong());
        }
        Ok(Self { base, bits })
    }
}

fn listed<T>(
    lookup: Lookup<'_>,
    variable: &str,
    read: impl Fn(&str) -> Result<T, String>,
) -> Result<Vec<T>, String> {
    let stated = lookup(variable).ok_or_else(|| format!("{variable} is required"))?;
    stated.split(',').map(str::trim).filter(|one| !one.is_empty()).map(read).collect()
}

pub fn outsides(lookup: Lookup<'_>) -> Result<Vec<Outside>, String> {
    listed(lookup, "LAB_OUTSIDE", str::parse)
}

pub fn proxies(lookup: Lookup<'_>) -> Result<Vec<Block>, String> {
    listed(lookup, "LAB_PROXIES", str::parse)
}

pub fn callee_port_after(lookup: Lookup<'_>) -> Result<Option<u16>, String> {
    let read = |stated: String| {
        stated.parse().map_err(|e| format!("LAB_CALLEE_PORT_AFTER {stated:?}: {e}"))
    };
    lookup("LAB_CALLEE_PORT_AFTER").map(read).transpose()
}

pub fn links_from(lookup: Lookup<'_>) -> Result<IpAddr, String> {
    let stated = lookup("LAB_LINKS_FROM").ok_or("LAB_LINKS_FROM is required")?;
    stated.parse().map_err(|e| format!("LAB_LINKS_FROM {stated:?}: {e}"))
}

pub fn peers(lookup: Lookup<'_>) -> Vec<String> {
    let stated = lookup("LAB_PEERS").unwrap_or_else(|| "alice,bob,charlie".to_string());
    stated.split(',').map(|one| one.trim().to_string()).collect()
}

pub fn callee(lookup: Lookup<'_>) -> String {
    lookup("LAB_CALLEE").unwrap_or_else(|| "bob".to_string())
}

pub fn tls_dir(lookup: Lookup<'_>) -> Result<PathBuf, String> {
    let stated = lookup("LAB_TLS_DIR");
    stated.map(PathBuf::from).ok_or_else(|| "LAB_TLS_DIR is required over TLS".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_block_holds_the_addresses_that_begin_as_it_does() {
        let holds = |block: &str, ip: &str| {
            block.parse::<Block>().expect("a block").holds(ip.parse().expect("an address"))
        };
        assert!(holds("192.0.2.0/25", "192.0.2.127") && !holds("192.0.2.0/25", "192.0.2.128"));
        assert!(holds("192.0.2.7", "192.0.2.7") && !holds("192.0.2.7", "192.0.2.6"));
        assert!(holds("0.0.0.0/0", "203.0.113.1") && !holds("0.0.0.0/0", "2001:db8::1"));
        assert!(holds("2001:db8::/32", "2001:db8:1::1") && !holds("2001:db8::/32", "2001:db9::1"));
        for wrong in ["192.0.2.0/33", "192.0.2.0/", "worker"] {
            assert!(wrong.parse::<Block>().is_err(), "{wrong:?}");
        }
    }

    #[test]
    fn an_outside_address_states_its_home_name_and_transport() {
        let read: Outside = "sip1=sip1.example@192.0.2.1:5061/tls".parse().expect("reads");
        assert_eq!((read.home.as_str(), read.name.as_str()), ("sip1", "sip1.example"));
        assert_eq!(read.address, "192.0.2.1:5061".parse().expect("an address"));
        assert!(read.is_secured());
        assert_eq!(read.realm(), "lab-tls");
        for wrong in ["", "sip1", "sip1=192.0.2.1:5061/tls", "sip1=a@192.0.2.1:5061/udp"] {
            assert!(wrong.parse::<Outside>().is_err(), "{wrong:?}");
        }
    }
}
